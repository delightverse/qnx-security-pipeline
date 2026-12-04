"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF consumers (Azure DevOps, IDE viewers).

Every result carries a stable fingerprint (rule, component, version or location), so a
code-scanning tool tracks the same finding across builds instead of reopening it.
Locations are paths inside the image, prefixed "image/".
"""

from __future__ import annotations

import hashlib
from typing import Any

from . import __version__
from .report import Report

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_SEVERITY_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _fp(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:32]


def _loc(path: str) -> dict[str, Any]:
    return {"physicalLocation": {"artifactLocation": {"uri": "image/" + path.lstrip("/")}}}


def to_sarif(r: Report, sbom: dict[str, Any]) -> dict[str, Any]:
    first_location: dict[str, str] = {}
    for comp in sbom.get("components", []):
        occ = ((comp.get("evidence") or {}).get("occurrences") or [{}])[0].get("location")
        if occ:
            first_location.setdefault(str(comp.get("name", "")), str(occ))

    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def rule(rid: str, name: str, desc: str, severity: str, help_uri: str = "",
             tags: tuple[str, ...] = ()) -> None:
        if rid in rules:
            return
        entry: dict[str, Any] = {
            "id": rid,
            "name": name,
            "shortDescription": {"text": name},
            "fullDescription": {"text": desc or name},
            "properties": {"security-severity": severity, "tags": ["security", *tags]},
        }
        if help_uri:
            entry["helpUri"] = help_uri
        rules[rid] = entry

    for f in r.findings:
        sev = f.severity.lower()
        score = f"{f.cvss:.1f}" if f.cvss is not None else _SEVERITY_SCORE.get(sev, "5.0")
        rule(f.id, f"{f.id} in {f.component}", f.description, score, f.url, ("vulnerability",))
        fix = ", ".join(x.lstrip("*") for x in f.fixed_in) or "no fix listed"
        kev = " Listed in CISA's Known Exploited Vulnerabilities catalog." if f.kev else ""
        results.append({
            "ruleId": f.id,
            "level": "error" if f.kev else _LEVEL.get(sev, "warning"),
            "message": {"text": f"{f.component} {f.installed} is affected by {f.id} ({f.severity}); "
                                f"fixed in {fix}.{kev} Matched by version: confirm it applies."},
            "locations": [_loc(first_location.get(f.component, f"sbom/{f.component}"))],
            "partialFingerprints": {"qsp/v1": _fp(f.id, f.component, f.installed)},
        })

    for f in r.triaged:
        sev = f.severity.lower()
        score = f"{f.cvss:.1f}" if f.cvss is not None else _SEVERITY_SCORE.get(sev, "5.0")
        rule(f.id, f"{f.id} in {f.component}", f.description, score, f.url, ("vulnerability",))
        why = ", ".join(x for x in (f.vex_justification.replace("_", " "), f.vex_detail) if x)
        results.append({
            "ruleId": f.id,
            "level": _LEVEL.get(sev, "warning"),
            "message": {"text": f"{f.component} {f.installed}: {f.id} triaged as {f.vex_state} ({why})."},
            "locations": [_loc(first_location.get(f.component, f"sbom/{f.component}"))],
            "partialFingerprints": {"qsp/v1": _fp(f.id, f.component, f.installed)},
            "suppressions": [{"kind": "external", "status": "accepted", "justification": why}],
        })

    for h in r.hardening:
        rid, sev = h.get("id", "QSP-H000"), h.get("severity", "medium")
        rule(rid, h.get("title", rid).split(":")[0], h.get("fix", ""), _SEVERITY_SCORE.get(sev, "5.0"),
             tags=("hardening",))
        where = h.get("location", "").split(" (")[0]
        results.append({
            "ruleId": rid,
            "level": _LEVEL.get(sev, "warning"),
            "message": {"text": f"{h.get('title', '')}. {h.get('evidence', '')} Fix: {h.get('fix', '')}"},
            "locations": [_loc(where or "image")],
            "partialFingerprints": {"qsp/v1": _fp(rid, h.get("title", ""), where)},
        })

    for s in r.secrets:
        key = "PRIVATE KEY" in s.kind
        rid = "QSP-S001" if key else "QSP-S002"
        rule(rid, "Private key in image" if key else "Credential in image",
             "A secret is shipped in the image, so everyone with the image (and every device built from it) "
             "has it.", "9.0", tags=("secret",))
        fix = "Generate keys on first boot." if key else "Remove it, rotate it, and load it at run time."
        shown = f" ({s.evidence})" if s.evidence else ""
        results.append({
            "ruleId": rid, "level": "error",
            "message": {"text": f"{s.kind} shipped at /{s.image_path.lstrip('/')}{shown}. {fix}"},
            "locations": [_loc(s.image_path)],
            "partialFingerprints": {"qsp/v1": _fp(rid, s.image_path, s.kind)},
        })

    for p in r.signatures.get("problems", []):
        rule("QSP-I002", "Package record without a valid trusted signature",
             "A QNX package record's signature is missing, invalid or from an untrusted key, so the "
             "files it lists cannot be trusted.", "9.0", tags=("supply-chain",))
        results.append({
            "ruleId": "QSP-I002", "level": "error",
            "message": {"text": f"Package {p.get('package')}: signature {p.get('status')}. "
                                f"{p.get('detail', '')}"},
            "locations": [_loc(f"sdp/{p.get('package')}")],
            "partialFingerprints": {"qsp/v1": _fp("QSP-I002", str(p.get("package")))},
        })

    if r.integrity.get("mismatch", 0):
        rule("QSP-I001", "File differs from its QNX package record",
             "The file in the image does not match the SHA-512 recorded by QNX.", "9.0",
             tags=("supply-chain",))
        results.append({
            "ruleId": "QSP-I001", "level": "error",
            "message": {"text": f"{r.integrity['mismatch']} file(s) differ from QNX package records; "
                                "see files.json for the list."},
            "locations": [_loc("image")],
            "partialFingerprints": {"qsp/v1": _fp("QSP-I001", r.image)},
        })

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "qnx-security-pipeline",
                "version": __version__,
                "informationUri": "https://github.com/delightverse/qnx-security-pipeline",
                "rules": sorted(rules.values(), key=lambda x: x["id"]),
            }},
            "automationDetails": {"id": f"qnx-image/{r.image}/"},
            "results": results,
        }],
    }
