"""Build a CycloneDX 1.6 SBOM for a QNX image from its buildfiles and the SDP package database."""

from __future__ import annotations

import json
import os
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .buildfile import Entry
from .packages import Package, PackageIndex, sha256_hex, sha512_b64
from .signatures import SigResult, verify_package
from .versions import Resolved, cpe_for, resolve

QNX_SUPPLIER = "BlackBerry Limited (QNX)"


@dataclass
class FileRecord:
    image_path: str
    host_path: str
    status: str  # verified | mismatch | first-party | generated | missing
    package_id: str = ""
    via_link: bool = False  # host path was a symlink; verified the file it points to


@dataclass
class PackageUse:
    package: Package
    files: list[FileRecord] = field(default_factory=list)
    resolved: Resolved | None = None


@dataclass
class Analysis:
    files: list[FileRecord]
    packages: dict[str, PackageUse]
    first_party: list[FileRecord]
    counts: dict[str, int]
    unparsed: list[Entry]
    warnings: list[str]
    signatures: dict[str, SigResult] = field(default_factory=dict)


def _find_host(entry: Entry, bases: tuple[Path, ...], target: Path, arch: str) -> Path | None:
    src = entry.source
    if not src:
        return None
    p = Path(src)
    if p.is_absolute():
        return p if p.is_file() else None
    rel = src.lstrip("/")
    for base in (*bases, target / arch, target):
        cand = base / rel
        if cand.is_file():
            return cand
    return None


def analyse(
    entries: list[Entry], index: PackageIndex, build_dir: Path, arch: str, project_dir: Path | None = None,
    verify_signatures: bool = False, trusted_keys: frozenset[str] = frozenset(),
) -> Analysis:
    """project_dir is the mkqnximage project (default: two levels above output/build)."""
    target = index.sdp_root / "target" / "qnx"
    build_dir = build_dir.resolve()
    project_dir = (project_dir or build_dir.parent.parent).resolve()
    bases = (build_dir, project_dir)
    # mkqnximage's own inputs and outputs; anything else on the host is first-party code.
    generated_roots = (build_dir, project_dir / "output", project_dir / "local")
    files: list[FileRecord] = []
    packages: dict[str, PackageUse] = {}
    first_party: list[FileRecord] = []
    counts = {"entries": len(entries), "inline": 0, "link": 0, "dir": 0, "unparsed": 0}
    unparsed: list[Entry] = []

    for e in entries:
        if e.kind != "file":
            counts[e.kind] = counts.get(e.kind, 0) + 1
            if e.kind == "unparsed":
                unparsed.append(e)
            continue
        host = _find_host(e, bases, target, arch)
        if host is None:
            files.append(FileRecord(e.target, e.source, "missing"))
            continue
        hit = index.lookup(host)
        if hit is not None:
            pkg, asset = hit
            status = "verified" if sha512_b64(host) == asset.sha512_b64 else "mismatch"
            rec = FileRecord(e.target, str(host), status, pkg.id, host.is_symlink())
            packages.setdefault(pkg.id, PackageUse(pkg)).files.append(rec)
        elif any(host.resolve().is_relative_to(g) for g in generated_roots):
            rec = FileRecord(e.target, str(host), "generated")
        else:
            rec = FileRecord(e.target, str(host), "first-party")
            first_party.append(rec)
        files.append(rec)

    for use in packages.values():
        if use.package.is_third_party:
            use.resolved = resolve(use.package, [Path(f.host_path) for f in use.files])

    signatures: dict[str, SigResult] = {}
    if verify_signatures:
        for pid, use in packages.items():
            r = verify_package(index.sdp_root, use.package.meta_dir)
            if trusted_keys and r.status == "valid" and r.key_fingerprint not in trusted_keys:
                r = SigResult("untrusted", r.key_fingerprint, "signed by a key not in the trusted list")
            signatures[pid] = r

    for rec in files:
        counts[rec.status] = counts.get(rec.status, 0) + 1
    return Analysis(files, packages, first_party, counts, unparsed, list(index.warnings), signatures)


def _prop(name: str, value: str) -> dict[str, str]:
    return {"name": f"qsp:{name}", "value": value}


def _package_component(use: PackageUse, sig: SigResult | None = None) -> dict[str, Any]:
    pkg = use.package
    statuses = {f.status for f in use.files}
    integrity = "verified" if statuses == {"verified"} else "mismatch"
    props = [
        _prop("package-id", pkg.id),
        _prop("package-version", pkg.version),
        _prop("integrity", integrity),
        _prop("file-count", str(len(use.files))),
    ]
    if sig is not None:
        props.append(_prop("signature", sig.status))
        if sig.key_fingerprint:
            props.append(_prop("signer-key-sha256", sig.key_fingerprint))
    comp: dict[str, Any] = {
        "type": "library",
        "bom-ref": f"pkg:{pkg.id}",
        "supplier": {"name": pkg.author or QNX_SUPPLIER},
    }
    if pkg.is_third_party:
        name = pkg.upstream_name or pkg.id
        comp["name"] = name
        comp["description"] = pkg.name
        r = use.resolved or Resolved(None, "unknown")
        props.append(_prop("version-source", r.source))
        if r.evidence:
            props.append(_prop("version-evidence", r.evidence))
        if r.version:
            comp["version"] = r.version
            comp["purl"] = f"pkg:generic/{name}@{r.version}"
            cpe = cpe_for(name, r.version)
            if cpe:
                comp["cpe"] = cpe
    else:
        comp["name"] = pkg.id
        comp["version"] = pkg.version
        comp["description"] = pkg.name
        comp["purl"] = f"pkg:generic/qnx/{pkg.id}@{pkg.version}"
    if pkg.vcs_url and pkg.vcs_commit:
        comp["externalReferences"] = [
            {"type": "vcs", "url": pkg.vcs_url, "comment": f"commit {pkg.vcs_commit}"}
        ]
    comp["properties"] = props
    comp["evidence"] = {
        "occurrences": [{"location": f.image_path} for f in sorted(use.files, key=lambda f: f.image_path)]
    }
    return comp


def _first_party_component(rec: FileRecord) -> dict[str, Any]:
    name = Path(rec.image_path).name
    return {
        "type": "application",
        "bom-ref": f"file:{rec.image_path}",
        "name": name,
        "hashes": [{"alg": "SHA-256", "content": sha256_hex(Path(rec.host_path))}],
        "properties": [_prop("origin", "first-party")],
        "evidence": {"occurrences": [{"location": rec.image_path}]},
    }


def to_cyclonedx(a: Analysis, image_name: str, sdp_label: str) -> dict[str, Any]:
    components = [_package_component(u, a.signatures.get(pid)) for pid, u in a.packages.items()]
    components += [_first_party_component(r) for r in a.first_party]
    components.sort(key=lambda c: c["bom-ref"])

    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    ts = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch else datetime.now(timezone.utc)
    serial = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(components, sort_keys=True))
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "timestamp": ts.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {"type": "application", "name": "qnx-security-pipeline", "version": __version__}
                ]
            },
            "component": {
                "type": "firmware",
                "bom-ref": "image",
                "name": image_name,
                "properties": [_prop("sdp", sdp_label)],
            },
        },
        "components": components,
        "dependencies": [{"ref": "image", "dependsOn": [c["bom-ref"] for c in components]}],
    }
