"""Release policy from a versioned file in the repository (qsp-policy.toml).

    [gate]
    fail_on = "kev"              # none | kev | critical | high | medium | low
    fail_on_secrets = true
    fail_on_hardening = "high"   # none | medium | high

    [trust]
    keys = []                    # extra trusted package-signing keys (SHA-256)

    [vex]
    files = ["qsp-vex.json"]     # triage decisions (CycloneDX VEX), relative to this file

Unknown sections or keys are errors, so a typo cannot silently weaken the gate.
Command-line options override the file.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

FAIL_LEVELS = ("none", "kev", "critical", "high", "medium", "low")
HARDENING_LEVELS = ("none", "medium", "high")
_FPR = re.compile(r"^[0-9a-f]{64}$")


class PolicyError(ValueError):
    pass


@dataclass
class Policy:
    fail_on: str = "none"
    fail_on_secrets: bool = False
    fail_on_hardening: str = "none"
    trusted_keys: list[str] = field(default_factory=list)
    vex_files: list[Path] = field(default_factory=list)
    source: str = ""


_SCHEMA: dict[str, dict[str, type]] = {
    "gate": {"fail_on": str, "fail_on_secrets": bool, "fail_on_hardening": str},
    "trust": {"keys": list},
    "vex": {"files": list},
}


def load(path: Path) -> Policy:
    try:
        doc: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise PolicyError(f"cannot read policy {path}: {exc}") from exc

    for section, body in doc.items():
        if section not in _SCHEMA:
            raise PolicyError(f"{path}: unknown section [{section}]")
        if not isinstance(body, dict):
            raise PolicyError(f"{path}: [{section}] must be a table")
        for key, value in body.items():
            expected = _SCHEMA[section].get(key)
            if expected is None:
                raise PolicyError(f"{path}: unknown key {section}.{key}")
            if not isinstance(value, expected):
                raise PolicyError(f"{path}: {section}.{key} must be a {expected.__name__}")

    gate, trust, vex = doc.get("gate", {}), doc.get("trust", {}), doc.get("vex", {})
    p = Policy(
        fail_on=gate.get("fail_on", "none"),
        fail_on_secrets=gate.get("fail_on_secrets", False),
        fail_on_hardening=gate.get("fail_on_hardening", "none"),
        trusted_keys=[str(k).lower() for k in trust.get("keys", [])],
        vex_files=[(path.parent / str(f)).resolve() for f in vex.get("files", [])],
        source=str(path),
    )
    if p.fail_on not in FAIL_LEVELS:
        raise PolicyError(f"{path}: gate.fail_on must be one of {', '.join(FAIL_LEVELS)}")
    if p.fail_on_hardening not in HARDENING_LEVELS:
        raise PolicyError(f"{path}: gate.fail_on_hardening must be one of {', '.join(HARDENING_LEVELS)}")
    bad = [k for k in p.trusted_keys if not _FPR.match(k)]
    if bad:
        raise PolicyError(f"{path}: trust.keys must be 64-character SHA-256 hex fingerprints: {bad[0]}")
    return p
