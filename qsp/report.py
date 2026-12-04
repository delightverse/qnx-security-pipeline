"""Combine the SBOM, the per-file integrity report and Grype's findings into one report.

Ranking: known-exploited (CISA KEV) first, then Grype's risk score, then
severity, then EPSS. Every finding is a *version match*: QNX may backport fixes
without changing version numbers, so findings are marked for review, never
asserted as exploitable.
"""

from __future__ import annotations

import html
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

    @property
    def sev_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.lower(), 0)


@dataclass
class Coverage:
    component: str
    version: str | None
    scanned: bool
    reason: str = ""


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


def coverage_from_sbom(sbom: dict[str, Any]) -> list[Coverage]:
    cov = []
    for comp in sbom.get("components", []):
        props = _props(comp)
        if "qsp:version-source" not in props:
            continue  # QNX's own code or first-party: not in public vulnerability databases
        version = comp.get("version")
        if comp.get("cpe"):
            cov.append(Coverage(comp["name"], version, True))
        elif not version:
            cov.append(Coverage(comp["name"], None, False, "upstream version unknown"))
        else:
            cov.append(Coverage(comp["name"], version, False, "no CPE mapping yet"))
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
    )


def policy_violations(r: Report, fail_on: str, fail_on_secrets: bool) -> list[str]:
    reasons = []
    if fail_on_secrets and r.secrets:
        reasons.append(f"{len(r.secrets)} private key(s) in the image")
    if r.integrity.get("mismatch", 0):
        reasons.append(f"{r.integrity['mismatch']} file(s) differ from QNX package records")
    if fail_on == "kev":
        n = sum(f.kev for f in r.findings)
        if n:
            reasons.append(f"{n} known-exploited vulnerability match(es)")
    elif fail_on != "none":
        threshold = SEVERITY_RANK[fail_on]
        n = sum(1 for f in r.findings if f.sev_rank >= threshold or f.kev)
        if n:
            reasons.append(f"{n} finding(s) at {fail_on} or above (or known-exploited)")
    return reasons


def to_json(r: Report) -> dict[str, Any]:
    d = asdict(r)
    d["counts"] = r.counts()
    return d


# ---------------------------------------------------------------- HTML

_CSS = """
:root{--red:#c8102e;--ink:#111;--paper:#fff;--muted:#555;--line:#ddd;--soft:#f6f6f6;
--crit:#7a0010;--high:#c8102e;--med:#8a5a00;--low:#3d5a80}
@media (prefers-color-scheme:dark){:root{--red:#ff5a6e;--ink:#f2f2f2;--paper:#0b0b0b;
--muted:#b5b5b5;--line:#333;--soft:#171717;--crit:#ff8a99;--high:#ff5a6e;--med:#f0b44c;--low:#9cc3f5}}
*{box-sizing:border-box}body{margin:0;background:var(--paper);color:var(--ink);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
header{background:#000;color:#fff;border-bottom:6px solid #c8102e;padding:24px 16px}
header h1{margin:0;font-size:22px;letter-spacing:.02em}header p{margin:4px 0 0;color:#ccc}
main{max-width:1100px;margin:0 auto;padding:16px}
h2{font-size:18px;border-left:5px solid var(--red);padding-left:10px;margin:32px 0 12px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.tile{border:1px solid var(--line);border-radius:6px;padding:12px;background:var(--soft)}
.tile b{display:block;font-size:26px}.tile span{color:var(--muted);font-size:13px}
.note{border:1px solid var(--line);border-left:5px solid var(--red);padding:10px 12px;background:var(--soft)}
.wrap{overflow-x:auto}table{border-collapse:collapse;width:100%;font-size:14px}
caption{text-align:left;color:var(--muted);padding:0 0 6px}
th,td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
th{background:var(--soft)}td.num{text-align:right;font-variant-numeric:tabular-nums}
.sev{font-weight:700}.sev-critical{color:var(--crit)}.sev-high{color:var(--high)}
.sev-medium{color:var(--med)}.sev-low{color:var(--low)}
.kev{display:inline-block;background:#c8102e;color:#fff;font-weight:700;font-size:12px;
padding:1px 6px;border-radius:3px}
a{color:var(--red)}a:focus-visible{outline:3px solid var(--red);outline-offset:2px}
details summary{cursor:pointer}footer{color:var(--muted);font-size:13px;margin:32px 0}
"""


def _e(s: Any) -> str:
    return html.escape(str(s), quote=True)


def _tile(value: Any, label: str) -> str:
    return f'<div class="tile"><b>{_e(value)}</b><span>{_e(label)}</span></div>'


def to_html(r: Report, generated_at: str) -> str:
    c = r.counts()
    integ = r.integrity
    pkg_files = integ.get("verified", 0) + integ.get("mismatch", 0)
    scanned = sum(1 for x in r.coverage if x.scanned)

    rows = []
    for f in r.findings:
        sev = f.severity.lower()
        cve = f'<a href="{_e(f.url)}">{_e(f.id)}</a>' if f.url else _e(f.id)
        kev = f'<span class="kev" title="On CISA KEV since {_e(f.kev_date)}">KEV</span>' if f.kev else ""
        epss = f"{f.epss * 100:.1f}%" if f.epss is not None else "–"
        risk = f"{f.risk:.1f}" if f.risk is not None else "–"
        desc = _e(f.description[:600] + ("…" if len(f.description) > 600 else ""))
        rows.append(
            f"<tr><td>{cve} {kev}<details><summary>Details</summary>{desc}</details></td>"
            f"<td>{_e(f.component)}</td><td>{_e(f.installed)}</td>"
            f"<td>{_e(', '.join(f.fixed_in) or 'none listed')}</td>"
            f'<td class="sev sev-{_e(sev)}">{_e(f.severity)}</td>'
            f'<td class="num">{epss}</td><td class="num">{risk}</td></tr>'
        )
    findings_html = (
        '<div class="wrap"><table><caption>Ranked: known-exploited first, then risk score, '
        "severity and EPSS.</caption><thead><tr><th scope=col>Vulnerability</th>"
        "<th scope=col>Component</th><th scope=col>Installed</th><th scope=col>Fixed in</th>"
        "<th scope=col>Severity</th><th scope=col>EPSS</th><th scope=col>Risk</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></div>"
        if rows else "<p>No vulnerabilities matched the scanned components.</p>"
    )

    cov_rows = "".join(
        f"<tr><td>{_e(x.component)}</td><td>{_e(x.version or 'unknown')}</td>"
        f"<td>{'Scanned' if x.scanned else 'Not scanned: ' + _e(x.reason)}</td></tr>"
        for x in r.coverage
    )
    sec_html = (
        "<ul>" + "".join(f"<li><code>{_e(s.image_path)}</code>: {_e(s.kind)}</li>" for s in r.secrets)
        + "</ul><p>Every device built from this image would share these keys. Generate them on "
        "first boot instead.</p>"
        if r.secrets else "<p>No private keys found in generated or first-party files.</p>"
    )

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>QNX image security report: {_e(r.image)}</title><style>{_CSS}</style></head>
<body><header><h1>QNX image security report</h1>
<p>{_e(r.image)} · SDP {_e(r.sdp)} · generated {_e(generated_at)}</p></header>
<main>
<h2>Summary</h2>
<div class="tiles">
{_tile(c['kev'], 'known-exploited matches')}
{_tile(c['critical'] + c['high'], 'critical or high')}
{_tile(len(r.findings), 'vulnerability matches')}
{_tile(f"{scanned}/{len(r.coverage)}", 'open-source components scanned')}
{_tile(f"{integ.get('verified', 0)}/{pkg_files}", 'package files verified')}
{_tile(len(r.secrets), 'private keys in image')}
</div>
<p class="note">Findings are matched by component version. QNX may backport fixes without
changing version numbers, and an advisory may depend on configuration. Review each finding's
applicability against the image and QNX security advisories before acting.</p>
<h2>Vulnerabilities</h2>{findings_html}
<h2>Scan coverage</h2>
<div class="wrap"><table><caption>Open-source components only. QNX's own components are not
in public vulnerability databases.</caption><thead><tr><th scope=col>Component</th>
<th scope=col>Version</th><th scope=col>Status</th></tr></thead><tbody>{cov_rows}</tbody></table></div>
<h2>File integrity</h2>
<p>{integ.get('verified', 0)} files verified against QNX's package records (SHA-512),
{integ.get('mismatch', 0)} mismatched. {integ.get('generated', 0)} generated by the image build,
{integ.get('first-party', 0)} first-party, {integ.get('missing', 0)} not found.</p>
<h2>Secrets in the image</h2>{sec_html}
<footer>qnx-security-pipeline {_e(r.tool_version)} · {r.components} SBOM components</footer>
</main></body></html>
"""
