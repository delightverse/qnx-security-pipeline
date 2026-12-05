"""Combine the SBOM, the per-file integrity report and Grype's findings into one report.

Ranking: known-exploited (CISA KEV) first, then Grype's risk score, then
severity, then EPSS. Every finding is a *version match*: QNX may backport fixes
without changing version numbers, so findings are marked for review, never
asserted as exploitable.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from . import __version__
from .secrets import SecretFinding

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
FAIL_LEVELS = ("none", "kev", "critical", "high", "medium", "low")


@dataclass
class Finding:
    id: str
    component: str
    installed: str
    fixed_in: list[str]
    severity: str
    kev: bool
    kev_date: str
    epss: float | None
    epss_percentile: float | None
    risk: float | None
    cvss: float | None
    url: str
    description: str
    vex_state: str = ""
    vex_justification: str = ""
    vex_detail: str = ""

    @property
    def sev_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.lower(), 0)


@dataclass
class Coverage:
    component: str
    version: str | None
    scanned: bool
    reason: str = ""
    source: str = ""  # how the version was found


@dataclass
class Report:
    image: str
    sdp: str
    tool_version: str
    integrity: dict[str, int]
    components: int
    findings: list[Finding]
    coverage: list[Coverage]
    secrets: list[SecretFinding]
    warnings: list[str] = field(default_factory=list)
    scanner: str = ""
    gate: list[str] | None = None  # None: no policy configured; []: passed
    signatures: dict[str, Any] = field(default_factory=dict)
    hardening: list[dict[str, str]] = field(default_factory=list)
    inventory: list[dict[str, Any]] = field(default_factory=list)
    triaged: list[Finding] = field(default_factory=list)  # suppressed by VEX, kept for the record
    binaries: dict[str, Any] = field(default_factory=dict)
    boot_services: list[dict[str, Any]] = field(default_factory=list)
    policy: str = ""

    def counts(self) -> dict[str, int]:
        c = {k: 0 for k in ("critical", "high", "medium", "low", "other")}
        for f in self.findings:
            key = f.severity.lower()
            c[key if key in c else "other"] += 1
        c["kev"] = sum(f.kev for f in self.findings)
        return c


def _float(v: Any) -> float | None:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _safe_url(u: Any) -> str:
    s = str(u or "")
    return s if s.startswith(("https://", "http://")) else ""


def parse_grype(doc: dict[str, Any]) -> list[Finding]:
    out: list[Finding] = []
    seen: set[tuple[str, str, str]] = set()
    for m in doc.get("matches", []) or []:
        v = m.get("vulnerability", {}) or {}
        a = m.get("artifact", {}) or {}
        key = (str(v.get("id", "")), str(a.get("name", "")), str(a.get("version", "")))
        if key in seen:  # Grype can report one CVE via several matchers
            continue
        seen.add(key)
        kev = v.get("knownExploited") or []
        epss = (v.get("epss") or [{}])[0] or {}
        cvss_scores = [
            _float((c.get("metrics") or {}).get("baseScore")) for c in (v.get("cvss") or [])
        ]
        cvss = max((s for s in cvss_scores if s is not None), default=None)
        fix = v.get("fix") or {}
        out.append(Finding(
            id=key[0],
            component=key[1],
            installed=key[2],
            fixed_in=[str(x) for x in (fix.get("versions") or [])],
            severity=str(v.get("severity") or "Unknown"),
            kev=bool(kev),
            kev_date=str(kev[0].get("dateAdded", "")) if kev else "",
            epss=_float(epss.get("epss")),
            epss_percentile=_float(epss.get("percentile")),
            risk=_float(v.get("risk", m.get("risk"))),
            cvss=cvss,
            url=_safe_url(v.get("dataSource")),
            description=str(v.get("description") or ""),
        ))
    out.sort(key=lambda f: (-f.kev, -(f.risk or 0.0), -f.sev_rank, -(f.epss or 0.0), f.id))
    return out


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p.get("name", ""): p.get("value", "") for p in comp.get("properties", [])}


def inventory_from_sbom(sbom: dict[str, Any]) -> list[dict[str, Any]]:
    """One row per SBOM component: what it is, where it came from, how it was checked."""
    rows = []
    for comp in sbom.get("components", []):
        props = _props(comp)
        if props.get("qsp:origin") == "first-party":
            origin = "Your code"
        elif "qsp:version-source" in props:
            origin = "Open source"
        else:
            origin = "QNX"
        occurrences = (comp.get("evidence") or {}).get("occurrences") or []
        rows.append({
            "name": str(comp.get("name", "")),
            "description": str(comp.get("description", "")),
            "version": str(comp.get("version") or ""),
            "origin": origin,
            "files": int(props.get("qsp:file-count", len(occurrences)) or 0),
            "integrity": props.get("qsp:integrity", "n/a" if origin == "Your code" else ""),
            "signature": props.get("qsp:signature", ""),
            "version_source": props.get("qsp:version-source", ""),
            "cpe": str(comp.get("cpe", "")),
        })
    order = {"Open source": 0, "Your code": 1, "QNX": 2}
    return sorted(rows, key=lambda x: (order[x["origin"]], x["name"].lower()))


def coverage_from_sbom(sbom: dict[str, Any]) -> list[Coverage]:
    cov = []
    for comp in sbom.get("components", []):
        props = _props(comp)
        if "qsp:version-source" not in props:
            continue  # QNX's own code or first-party: not in public vulnerability databases
        version = comp.get("version")
        src = props["qsp:version-source"]
        if comp.get("cpe"):
            cov.append(Coverage(comp["name"], version, True, "", src))
        elif not version:
            cov.append(Coverage(comp["name"], None, False, "upstream version unknown", src))
        else:
            cov.append(Coverage(comp["name"], version, False, "no CPE mapping yet", src))
    return sorted(cov, key=lambda c: (c.scanned, c.component))


def build(sbom: dict[str, Any], file_report: dict[str, Any], grype: dict[str, Any],
          secrets: list[SecretFinding]) -> Report:
    meta = sbom.get("metadata", {}).get("component", {})
    sdp = _props(meta).get("qsp:sdp", "")
    return Report(
        image=str(meta.get("name", "qnx-image")),
        sdp=sdp,
        tool_version=__version__,
        integrity={k: int(v) for k, v in (file_report.get("counts") or {}).items()},
        components=len(sbom.get("components", [])),
        findings=parse_grype(grype),
        coverage=coverage_from_sbom(sbom),
        secrets=secrets,
        warnings=[str(w) for w in file_report.get("warnings", [])],
        scanner=_scanner(grype),
        signatures=dict(file_report.get("signatures") or {}),
        hardening=[dict(h) for h in file_report.get("hardening") or []],
        inventory=inventory_from_sbom(sbom),
        binaries=dict(file_report.get("binaries") or {}),
        boot_services=[dict(x) for x in file_report.get("boot_services") or []],
    )


def _scanner(grype: dict[str, Any]) -> str:
    d = grype.get("descriptor") or {}
    name, ver = d.get("name"), d.get("version")
    return f"{name} {ver}" if name and ver else ""


def _n(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


HARDENING_RANK = {"high": 3, "medium": 2, "low": 1}


def policy_violations(r: Report, fail_on: str, fail_on_secrets: bool,
                      fail_on_hardening: str = "none") -> list[str]:
    reasons = []
    if fail_on_secrets and r.secrets:
        n_secrets = _n(len(r.secrets), "secret", "secrets")
        reasons.append(f"{n_secrets} in the image (private keys, tokens or passwords)")
    if r.integrity.get("mismatch", 0):
        changed = _n(r.integrity["mismatch"], "file differs", "files differ")
        reasons.append(f"{changed} from QNX package records")
    if fail_on_hardening != "none":
        floor = HARDENING_RANK[fail_on_hardening]
        n = sum(1 for h in r.hardening if HARDENING_RANK.get(h.get("severity", ""), 0) >= floor)
        if n:
            found = _n(n, "hardening finding", "hardening findings")
            reasons.append(f"{found} at {fail_on_hardening} or above")
    sig_problems = len(r.signatures.get("problems", []))
    if sig_problems:
        reasons.append(_n(sig_problems, "package record lacks", "package records lack")
                       + " a valid trusted signature")
    if len(r.signatures.get("signers", {})) > 1:
        reasons.append("package records are signed by more than one key")
    if fail_on == "kev":
        n = sum(f.kev for f in r.findings)
        if n:
            reasons.append(_n(n, "known-exploited vulnerability", "known-exploited vulnerabilities"))
    elif fail_on != "none":
        threshold = SEVERITY_RANK[fail_on]
        n = sum(1 for f in r.findings if f.sev_rank >= threshold or f.kev)
        if n:
            reasons.append(_n(n, "finding", "findings") + f" at {fail_on} or above, or known-exploited")
    return reasons


REPORT_SCHEMA_VERSION = 1
REPORT_SCHEMA_URL = ("https://github.com/delightverse/qnx-security-pipeline/blob/main/"
                     "schemas/report.schema.json")


def to_json(r: Report) -> dict[str, Any]:
    d = {"schema": REPORT_SCHEMA_URL, "schema_version": REPORT_SCHEMA_VERSION, **asdict(r)}
    d["counts"] = r.counts()
    return d
