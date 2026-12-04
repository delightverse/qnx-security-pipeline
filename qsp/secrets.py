"""Detect private keys shipped inside the image.

Only files that are not from a QNX package are checked (generated and
first-party files): that is where build-time secrets end up.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

_PRIVATE_KEY_RE = re.compile(rb"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
_MAX_BYTES = 1024 * 1024


@dataclass(frozen=True)
class SecretFinding:
    image_path: str
    kind: str  # e.g. "OPENSSH PRIVATE KEY"


def scan_file(image_path: str, host_path: Path) -> SecretFinding | None:
    try:
        if not host_path.is_file() or host_path.stat().st_size > _MAX_BYTES:
            return None
        head = host_path.read_bytes()
    except OSError:
        return None
    m = _PRIVATE_KEY_RE.search(head)
    if m is None:
        return None
    label = (m.group(1).decode("ascii", "replace").strip() + " PRIVATE KEY").strip()
    return SecretFinding(image_path, label)


def scan_files(files: list[dict[str, str]]) -> list[SecretFinding]:
    """files: entries of the per-file report (image_path, host_path, status)."""
    found = []
    for f in files:
        if f.get("status") not in ("generated", "first-party"):
            continue
        hit = scan_file(f["image_path"], Path(f["host_path"]))
        if hit is not None:
            found.append(hit)
    return sorted(found, key=lambda s: s.image_path)
