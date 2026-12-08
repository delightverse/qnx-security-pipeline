"""Command-line entry point: python3 -m qsp sbom ..."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from dataclasses import asdict
from pathlib import Path
from typing import Any

from .buildfile import declared_arch, parse_build_dir
from .elfcheck import listens, machine
from .hardening import SEVERITY_RANK, check_binaries, collect_texts, run_checks
from .packages import PackageIndex
from .policy import Policy, PolicyError
from .policy import load as load_policy
from .report import FAIL_LEVELS
from .sbom import analyse, to_cyclonedx
from .secrets import merge, scan_files, scan_texts
from .signatures import KNOWN_QNX_KEYS, SigResult
from .surface import boot_services

EXIT_OK, EXIT_ERROR, EXIT_INTEGRITY, EXIT_POLICY = 0, 1, 2, 3


def _cmd_sbom(args: argparse.Namespace) -> int:
    sdp = Path(args.sdp or os.environ.get("QNX_SDP", "")).expanduser()
    if not str(sdp) or not sdp.is_dir():
        print("error: --sdp not given and QNX_SDP not set to an SDP directory", file=sys.stderr)
        return EXIT_ERROR
    build_dir = Path(args.build_dir).expanduser()
    if not build_dir.is_dir():
        print(f"error: build directory not found: {build_dir}", file=sys.stderr)
        return EXIT_ERROR

    try:
        index = PackageIndex(sdp)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR

    entries = parse_build_dir(build_dir)
    if not entries:
        print(f"error: no *.build files with entries in {build_dir}", file=sys.stderr)
        return EXIT_ERROR

    project = Path(args.project_dir).expanduser() if args.project_dir else None
    try:
        pol = load_policy(Path(args.policy)) if args.policy else Policy()
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    trusted = frozenset() if args.trust_any_key else frozenset(
        [*KNOWN_QNX_KEYS, *pol.trusted_keys, *(k.lower() for k in args.trusted_key)])
    declared = declared_arch(build_dir)
    arch = args.arch or declared or "x86_64"
    a = analyse(entries, index, build_dir, arch, project,
                verify_signatures=not args.no_signatures, trusted_keys=trusted)
    sig_summary = summarise_signatures(a.signatures)
    file_dicts = [vars(f) for f in a.files]
    hardening = run_checks(entries, file_dicts)
    texts = collect_texts(entries, file_dicts)
    scripts = [(t.image_path, t.text) for t in texts
               if t.image_path.endswith(".sh") or "startup" in t.image_path.rsplit("/", 1)[-1]
               or t.image_path.endswith((".script", "/script"))]
    # Programs started at boot that no name list knows: read their binaries for
    # listen()/accept(), so a team's own network daemon is marked network-facing.
    unnamed = {s.name for s in boot_services(scripts) if not s.network}
    listeners = {Path(f.image_path).name for f in a.files
                 if Path(f.image_path).name in unnamed
                 and f.status in ("verified", "first-party", "generated", "mismatch")
                 and listens(Path(f.host_path))}
    services = boot_services(scripts, listeners=listeners)
    secrets = merge(scan_files(file_dicts), scan_texts([(t.image_path, t.text) for t in texts]))
    binaries, binary_findings = check_binaries(file_dicts)
    hardening = sorted(hardening + binary_findings,
                       key=lambda h: (-SEVERITY_RANK[h.severity], h.id, h.location))
    bom = to_cyclonedx(a, args.name, sdp.name)

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2, sort_keys=False) + "\n", encoding="utf-8")

    if args.report:
        report = {
            "counts": a.counts,
            "files": [vars(f) for f in sorted(a.files, key=lambda f: f.image_path)],
            "unparsed": [
                f"{e.buildfile}:{e.line}: {e.raw}  (type={e.attrs.get('type', 'file')})" for e in a.unparsed
            ],
            "warnings": a.warnings,
            "signatures": sig_summary,
            "hardening": [asdict(h) for h in hardening],
            "binaries": binaries,
            "boot_services": [{**asdict(s), "network": s.network} for s in services],
            "secrets": [asdict(x) for x in secrets],
        }
        Path(args.report).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    c = a.counts
    third = [u for u in a.packages.values() if u.package.is_third_party]
    unknown = sorted(
        u.package.upstream_name or u.package.id
        for u in third
        if not (u.resolved and u.resolved.version)
    )
    print(f"SBOM written: {out}", file=sys.stderr)
    print(
        f"  image entries {c['entries']}: files verified {c.get('verified', 0)}, "
        f"mismatch {c.get('mismatch', 0)}, first-party {c.get('first-party', 0)}, "
        f"generated {c.get('generated', 0)}, missing {c.get('missing', 0)}; "
        f"inline {c.get('inline', 0)}, links {c.get('link', 0)}, dirs {c.get('dir', 0)}, "
        f"unparsed {c.get('unparsed', 0)}",
        file=sys.stderr,
    )
    print(
        f"  components: {len(a.packages)} QNX packages ({len(third)} open source), "
        f"{len(a.first_party)} first-party files",
        file=sys.stderr,
    )
    if unknown:
        print(f"  upstream version unknown: {', '.join(unknown)}", file=sys.stderr)
    for w in a.warnings:
        print(f"  warning: {w}", file=sys.stderr)

    if hardening:
        print(f"  hardening findings: {len(hardening)} ("
              + ", ".join(f"{h.id} {h.severity}" for h in hardening[:6])
              + (" ..." if len(hardening) > 6 else "") + ")", file=sys.stderr)
    if sig_summary["checked"]:
        signers = ", ".join(f"{k[:16]}... ({n})" for k, n in sig_summary["signers"].items()) or "none"
        print(f"  package signatures: {sig_summary['counts']}; signer keys: {signers}", file=sys.stderr)
        for p in sig_summary["problems"]:
            print(f"  signature {p['status']}: {p['package']} {p['detail']}", file=sys.stderr)

    missing = sorted(f.image_path for f in a.files if f.status == "missing")
    if missing:
        print(f"  missing on the build host: {', '.join(missing[:5])}"
              + (" ..." if len(missing) > 5 else ""), file=sys.stderr)
    # The boot image declares its architecture ([virtual=...]); the team's own
    # programs are named by full path, so their ELF headers are a second witness.
    # (Files from the SDP are looked up under the chosen architecture, so they
    # cannot tell whether that choice was right.)
    own = Counter(m for f in a.files if f.status == "first-party"
                  for m in [machine(Path(f.host_path))] if m)
    witnesses = [(declared, "the boot image declares")] if declared else []
    if own:
        top = own.most_common(1)[0][0]
        witnesses.append((top, f"{own[top]} of your {sum(own.values())} programs are"))

    failed = []
    for seen, how in witnesses:
        if seen != arch:
            print(f"  error: {how} {seen}, but the audit used {arch}", file=sys.stderr)
            failed.append(f"architecture {arch} does not match the image ({seen})")
            break
    if c.get("mismatch", 0):
        failed.append("files differ from the QNX package records")
    if sig_summary["problems"]:
        failed.append("package records without a valid trusted signature")
    if len(sig_summary["signers"]) > 1:
        failed.append("package records signed by more than one key")
    if args.strict and failed:
        print("FAIL: " + "; ".join(failed), file=sys.stderr)
        return EXIT_INTEGRITY
    return EXIT_OK


def summarise_signatures(sigs: dict[str, SigResult]) -> dict[str, Any]:
    counts: dict[str, int] = {}
    signers: dict[str, int] = {}
    problems = []
    for pid, r in sorted(sigs.items()):
        counts[r.status] = counts.get(r.status, 0) + 1
        if r.key_fingerprint and r.status in ("valid", "untrusted"):
            signers[r.key_fingerprint] = signers.get(r.key_fingerprint, 0) + 1
        if r.status != "valid":
            problems.append({"package": pid, "status": r.status, "detail": r.detail})
    return {"checked": bool(sigs), "counts": counts, "signers": signers, "problems": problems}


def _cmd_report(args: argparse.Namespace) -> int:
    from datetime import datetime, timezone

    from .report import build, policy_violations, to_json
    from .report_html import render
    from .secrets import SecretFinding, scan_files

    try:
        sbom = json.loads(Path(args.sbom).read_text(encoding="utf-8"))
        files = json.loads(Path(args.files).read_text(encoding="utf-8")) if args.files else {}
        grype = json.loads(Path(args.grype).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        pol = load_policy(Path(args.policy)) if args.policy else Policy()
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    # Command-line options override the policy file.
    fail_on = args.fail_on if args.fail_on is not None else pol.fail_on
    fail_on_secrets = args.fail_on_secrets or pol.fail_on_secrets
    fail_on_hardening = (args.fail_on_hardening if args.fail_on_hardening is not None
                         else pol.fail_on_hardening)

    if not args.files:
        print("note: no --files report: vulnerabilities only (integrity, hardening and secrets "
              "were checked when the image was built)", file=sys.stderr)
    # The SBOM stage scans for secrets (files and inline buildfile content); older
    # files.json without that list fall back to scanning the files for private keys.
    if "secrets" in files:
        secrets = [SecretFinding(**x) for x in files["secrets"]]
    else:
        secrets = scan_files(files.get("files", []))
    r = build(sbom, files, grype, secrets)
    vex_paths = [*pol.vex_files, *(Path(v) for v in args.vex)]
    if vex_paths:
        from .vex import VexError
        from .vex import apply as apply_vex
        from .vex import load as load_vex
        try:
            statements = [s for p in vex_paths for s in load_vex(p)]
        except VexError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return EXIT_ERROR
        r.findings, r.triaged = apply_vex(r.findings, statements, sbom)
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    when = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch else datetime.now(timezone.utc)
    stamp = when.strftime("%Y-%m-%d %H:%M UTC")

    reasons = policy_violations(r, fail_on, fail_on_secrets, fail_on_hardening)
    configured = fail_on != "none" or fail_on_secrets or fail_on_hardening != "none"
    r.gate = reasons if configured else None
    rules = [] if fail_on == "none" else [
        "block on known-exploited vulnerabilities" if fail_on == "kev"
        else f"block on {fail_on} or higher, or known-exploited"]
    if fail_on_secrets:
        rules.append("block on secrets in the image")
    if fail_on_hardening != "none":
        rules.append(f"block on {fail_on_hardening}-severity hardening findings or worse")
    rules.append("block on files that differ from QNX package records")
    r.policy = "; ".join(rules) + "." if configured else ""

    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(r, stamp), encoding="utf-8")
    if args.sarif:
        from .sarif import to_sarif
        Path(args.sarif).write_text(json.dumps(to_sarif(r, sbom), indent=2) + "\n", encoding="utf-8")
    if args.json:
        Path(args.json).write_text(json.dumps(to_json(r), indent=2) + "\n", encoding="utf-8")

    c = r.counts()
    not_scanned = [x.component for x in r.coverage if not x.scanned]
    print(f"Report written: {out}", file=sys.stderr)
    print(
        f"  {len(r.findings)} matches ({c['kev']} known-exploited, {c['critical']} critical, "
        f"{c['high']} high); secrets in image: {len(r.secrets)}",
        file=sys.stderr,
    )
    if not_scanned:
        print(f"  not scanned: {', '.join(not_scanned)}", file=sys.stderr)

    for reason in reasons:
        print(f"POLICY FAIL: {reason}", file=sys.stderr)
    return EXIT_POLICY if reasons else EXIT_OK


def _load_json(path: str) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{path}: expected a JSON object")
    return data


def _cmd_diff(args: argparse.Namespace) -> int:
    from .diff import compare, new_risk, to_markdown

    try:
        old_sbom, new_sbom = _load_json(args.old), _load_json(args.new)
        old_rep = _load_json(args.old_report) if args.old_report else None
        new_rep = _load_json(args.new_report) if args.new_report else None
    except (OSError, ValueError) as exc:
        print(f"error: cannot read input: {exc}", file=sys.stderr)
        return EXIT_ERROR
    if (old_rep is None) != (new_rep is None):
        print("error: give both --old-report and --new-report, or neither", file=sys.stderr)
        return EXIT_ERROR
    if args.fail_on_new != "none" and old_rep is None:
        print("error: --fail-on-new needs --old-report and --new-report", file=sys.stderr)
        return EXIT_ERROR

    d = compare(old_sbom, new_sbom, old_rep, new_rep)
    md = to_markdown(d, Path(args.old).name if not args.old_name else args.old_name,
                     Path(args.new).name if not args.new_name else args.new_name)
    if args.markdown:
        Path(args.markdown).write_text(md, encoding="utf-8")
    else:
        print(md, end="")
    if args.json:
        Path(args.json).write_text(json.dumps(asdict(d), indent=2) + "\n", encoding="utf-8")
    blocking = new_risk(d, args.fail_on_new)
    for f in blocking:
        sev = f.get("severity", "")
        print(f"POLICY FAIL: introduces {f['id']} in {f['component']} ({sev})", file=sys.stderr)
    return EXIT_POLICY if blocking else EXIT_OK


def _cmd_sign(args: argparse.Namespace) -> int:
    from .signing import SigningError, sign, verify

    try:
        for f in args.files:
            if args.cmd == "sign":
                print(f"signed: {sign(Path(f), Path(args.key))}", file=sys.stderr)
            elif verify(Path(f), Path(args.key)):
                print(f"verified: {f}", file=sys.stderr)
            else:
                print(f"FAIL: signature does not match {f}", file=sys.stderr)
                return EXIT_INTEGRITY
    except SigningError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="qsp", description="QNX security pipeline")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sbom", help="generate a CycloneDX SBOM for a QNX image")
    s.add_argument("--build-dir", required=True, help="mkqnximage output/build directory")
    s.add_argument("--project-dir", help="mkqnximage project folder (default: build dir's grandparent)")
    s.add_argument("--sdp", help="SDP root, e.g. ~/qnx/qnx805 (default: $QNX_SDP)")
    s.add_argument("--arch", default=None,
                   help="target architecture (default: from the buildfile's [virtual=...], else x86_64)")
    s.add_argument("--name", default="qnx-image", help="name of the image in the SBOM")
    s.add_argument("-o", "--output", default="sbom.cdx.json", help="SBOM output path")
    s.add_argument("--report", help="also write a per-file integrity report (JSON)")
    s.add_argument("--strict", action="store_true",
                   help="exit 2 if any file or package signature fails verification")
    s.add_argument("--policy", help="release policy file; its [trust] keys are added")
    s.add_argument("--trusted-key", action="append", default=[], metavar="SHA256",
                   help="also trust this package-signing key (SHA-256 fingerprint, repeatable); "
                        "QNX's SDP 8.0 key is trusted by default")
    s.add_argument("--trust-any-key", action="store_true",
                   help="accept any signing key (report it, but do not pin)")
    s.add_argument("--no-signatures", action="store_true", help="skip package signature verification")
    s.set_defaults(func=_cmd_sbom)

    r = sub.add_parser("report", help="build the security report from SBOM, file report and Grype JSON")
    r.add_argument("--sbom", required=True, help="CycloneDX SBOM from 'qsp sbom'")
    r.add_argument("--files", help="per-file report from 'qsp sbom --report'; leave it out to "
                   "re-scan a released SBOM for new vulnerabilities only")
    r.add_argument("--grype", required=True, help="Grype JSON output for the SBOM")
    r.add_argument("-o", "--output", default="report.html", help="HTML report path")
    r.add_argument("--json", help="also write the report as JSON")
    r.add_argument("--sarif", help="also write findings as SARIF 2.1.0 (GitHub code scanning, SARIF viewers)")
    r.add_argument("--policy", help="release policy file (qsp-policy.toml); options below override it")
    r.add_argument("--vex", action="append", default=[], metavar="FILE",
                   help="CycloneDX VEX file with triage decisions (repeatable; adds to the policy's)")
    r.add_argument("--fail-on", choices=FAIL_LEVELS, default=None,
                   help="exit 3 if findings reach this level (kev = known-exploited only)")
    r.add_argument("--fail-on-secrets", action="store_true",
                   help="exit 3 if secrets (private keys, tokens, passwords) are in the image")
    r.add_argument("--fail-on-hardening", choices=("none", "medium", "high"), default=None,
                   help="exit 3 on hardening findings at this severity or worse")
    r.set_defaults(func=_cmd_report)

    d = sub.add_parser("diff", help="compare two builds: component changes, vulnerabilities introduced/fixed")
    d.add_argument("old", help="previous SBOM (sbom.cdx.json)")
    d.add_argument("new", help="new SBOM")
    d.add_argument("--old-report", help="previous report.json, to compare vulnerabilities")
    d.add_argument("--new-report", help="new report.json")
    d.add_argument("--old-name", help="label for the previous build (default: file name)")
    d.add_argument("--new-name", help="label for the new build")
    d.add_argument("--markdown", help="write Markdown here instead of printing it")
    d.add_argument("--json", help="also write the comparison as JSON")
    d.add_argument("--fail-on-new", choices=FAIL_LEVELS, default="none",
                   help="exit 3 if the new build introduces findings at this level (kev = known-exploited)")
    d.set_defaults(func=_cmd_diff)

    for name, helptext, keyhelp in (
        ("sign", "sign files (SBOM, report) with an EC or RSA private key", "private key (PEM)"),
        ("verify", "verify FILE.sig signatures with the public key", "public key (PEM)"),
    ):
        g = sub.add_parser(name, help=helptext)
        g.add_argument("--key", required=True, help=keyhelp)
        g.add_argument("files", nargs="+", help="files to sign or verify")
        g.set_defaults(func=_cmd_sign)
    args = p.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
