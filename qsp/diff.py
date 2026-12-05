"""Compare two builds: components added, removed or changed, and vulnerabilities
introduced or fixed. Output as Markdown (for a pull request) and JSON; can gate on
newly introduced risk only (--fail-on-new)."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _props(comp: dict[str, Any]) -> dict[str, str]:
    return {p.get("name", ""): p.get("value", "") for p in comp.get("properties", [])}


def components(sbom: dict[str, Any]) -> dict[str, str]:
    """Identity -> version. QNX packages are identified by package id, others by name."""
    out = {}
    for c in sbom.get("components", []):
        p = _props(c)
        ident = p.get("qsp:package-id") if "qsp:version-source" not in p and p.get("qsp:package-id") else None
        name = ident or str(c.get("name", ""))
        out[name] = str(c.get("version") or p.get("qsp:package-version") or "")
    return out


def _vulns(report: dict[str, Any] | None) -> dict[tuple[str, str], dict[str, Any]]:
    if not report:
        return {}
    return {(f["id"], f["component"]): f for f in report.get("findings", [])}


@dataclass
class Diff:
    added: list[tuple[str, str]] = field(default_factory=list)
    removed: list[tuple[str, str]] = field(default_factory=list)
    changed: list[tuple[str, str, str]] = field(default_factory=list)
    new_vulns: list[dict[str, Any]] = field(default_factory=list)
    fixed_vulns: list[dict[str, Any]] = field(default_factory=list)
    compared_vulns: bool = False


def _rank(f: dict[str, Any]) -> tuple[bool, int, str]:
    return (not f.get("kev"), -SEVERITY_RANK.get(str(f.get("severity", "")).lower(), 0), str(f["id"]))


def compare(old_sbom: dict[str, Any], new_sbom: dict[str, Any],
            old_report: dict[str, Any] | None = None, new_report: dict[str, Any] | None = None) -> Diff:
    a, b = components(old_sbom), components(new_sbom)
    d = Diff(
        added=sorted((k, b[k]) for k in b.keys() - a.keys()),
        removed=sorted((k, a[k]) for k in a.keys() - b.keys()),
        changed=sorted((k, a[k], b[k]) for k in a.keys() & b.keys() if a[k] != b[k]),
        compared_vulns=old_report is not None and new_report is not None,
    )
    if d.compared_vulns:
        va, vb = _vulns(old_report), _vulns(new_report)
        d.new_vulns = sorted((vb[k] for k in vb.keys() - va.keys()), key=_rank)
        d.fixed_vulns = sorted((va[k] for k in va.keys() - vb.keys()), key=_rank)
    return d


def new_risk(d: Diff, level: str) -> list[dict[str, Any]]:
    """Newly introduced findings at or above level (kev: known-exploited only)."""
    if level == "none":
        return []
    if level == "kev":
        return [f for f in d.new_vulns if f.get("kev")]
    floor = SEVERITY_RANK[level]
    return [f for f in d.new_vulns
            if f.get("kev") or SEVERITY_RANK.get(str(f.get("severity", "")).lower(), 0) >= floor]


def to_markdown(d: Diff, old_name: str, new_name: str) -> str:
    lines = [f"### QNX image changes: `{old_name}` → `{new_name}`", ""]
    if not (d.added or d.removed or d.changed):
        lines.append("No component changes.")
    else:
        lines += ["| Change | Component | Version |", "|---|---|---|"]
        lines += [f"| Added | `{n}` | {v or '–'} |" for n, v in d.added]
        lines += [f"| Removed | `{n}` | {v or '–'} |" for n, v in d.removed]
        lines += [f"| Changed | `{n}` | {o or '–'} → {v or '–'} |" for n, o, v in d.changed]
    if d.compared_vulns:
        lines += ["", f"**Vulnerabilities:** {len(d.new_vulns)} introduced, {len(d.fixed_vulns)} fixed."]
        if d.new_vulns:
            lines += ["", "| Introduced | Component | Severity | Known exploited |", "|---|---|---|---|"]
            for f in d.new_vulns[:50]:
                kev = "yes" if f.get("kev") else ""
                lines.append(f"| {f['id']} | `{f['component']}` {f.get('installed', '')} | "
                             f"{f.get('severity', '')} | {kev} |")
            if len(d.new_vulns) > 50:
                lines.append(f"| … | {len(d.new_vulns) - 50} more | | |")
    return "\n".join(lines) + "\n"
