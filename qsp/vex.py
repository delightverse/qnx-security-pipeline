"""Triage decisions as CycloneDX VEX, applied to the vulnerability findings.

A VEX file records, per vulnerability, whether it affects the product:

    {"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": [{
        "id": "CVE-2026-123158",
        "analysis": {"state": "not_affected", "justification": "requires_configuration",
                     "detail": "Needs musl libc without PAM; QNX uses PAM."},
        "affects": [{"ref": "openssh"}]}]}

"affects" refs match a component's name, bom-ref or purl; with no "affects" the
statement covers the vulnerability in every component.

not_affected, false_positive and resolved remove a finding from the counts and the
release gate; it stays listed under "Triaged" with its justification. exploitable and
in_triage keep it active, annotated. Suppressing statements must say why
(justification or detail): an unexplained suppression is rejected.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .report import Finding

STATES = ("resolved", "resolved_with_pedigree", "exploitable", "in_triage", "false_positive", "not_affected")
SUPPRESSING = ("resolved", "resolved_with_pedigree", "false_positive", "not_affected")
JUSTIFICATIONS = (
    "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
    "requires_environment", "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter",
    "protected_by_mitigating_control",
)


class VexError(ValueError):
    pass


@dataclass(frozen=True)
class Statement:
    id: str
    state: str
    justification: str = ""
    detail: str = ""
    refs: frozenset[str] = field(default_factory=frozenset)
    source: str = ""


def load(path: Path) -> list[Statement]:
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise VexError(f"cannot read VEX {path}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise VexError(f"{path}: expected a CycloneDX document with a 'vulnerabilities' list")
    out = []
    for i, v in enumerate(doc["vulnerabilities"]):
        where = f"{path}: vulnerabilities[{i}]"
        if not isinstance(v, dict) or not isinstance(v.get("id"), str) or not v["id"]:
            raise VexError(f"{where}: missing 'id'")
        a = v.get("analysis") or {}
        state = a.get("state", "")
        if state not in STATES:
            raise VexError(f"{where} ({v['id']}): analysis.state must be one of {', '.join(STATES)}")
        just, detail = str(a.get("justification", "")), str(a.get("detail", "")).strip()
        if just and just not in JUSTIFICATIONS:
            raise VexError(f"{where} ({v['id']}): unknown justification {just!r}")
        if state in SUPPRESSING and not (just or detail):
            raise VexError(f"{where} ({v['id']}): '{state}' needs a justification or detail")
        refs = frozenset(str(x.get("ref", "")) for x in v.get("affects") or [] if isinstance(x, dict))
        out.append(Statement(v["id"], state, just, detail, frozenset(r for r in refs if r), str(path)))
    return out


def _aliases(sbom: dict[str, Any]) -> dict[str, set[str]]:
    """Component name -> every identifier a VEX ref may use for it."""
    out: dict[str, set[str]] = {}
    for c in sbom.get("components", []):
        name = str(c.get("name", ""))
        out.setdefault(name, set()).update(
            x for x in (name, str(c.get("bom-ref", "")), str(c.get("purl", ""))) if x)
    return out


def apply(findings: list[Finding], statements: list[Statement],
          sbom: dict[str, Any]) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active, triaged), annotating each with its VEX decision."""
    aliases = _aliases(sbom)
    active: list[Finding] = []
    triaged: list[Finding] = []
    for f in findings:
        names = aliases.get(f.component, {f.component})
        match = next((s for s in statements
                      if s.id == f.id and (not s.refs or s.refs & names)), None)
        if match is None:
            active.append(f)
            continue
        annotated = replace(f, vex_state=match.state, vex_justification=match.justification,
                            vex_detail=match.detail)
        (triaged if match.state in SUPPRESSING else active).append(annotated)
    return active, triaged
