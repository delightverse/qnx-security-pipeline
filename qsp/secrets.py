"""Detect secrets shipped inside the image: private keys, cloud and API tokens, and
passwords assigned in configuration files.

Only files that are not from a QNX package are checked (generated and first-party
files, and inline files from the buildfiles): that is where build-time secrets end up.
Matched values are never reported in full, so the report cannot become the leak.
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
    evidence: str = ""  # redacted: first characters and length only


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


# Token formats with distinctive prefixes, so false positives are rare.
_TOKENS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key ID", re.compile(r"\b(AKIA[0-9A-Z]{16})\b")),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b")),
    ("Slack token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b")),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b")),
    ("Stripe live key", re.compile(r"\b(sk_live_[0-9A-Za-z]{20,})\b")),
    ("JSON Web Token", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
]
# The key may carry a prefix such as db_ or app- (db_password), so no \b before it.
# Not after "/" or ".": buildfile lines such as /etc/passwd=output/passwd and
# /bin/pwd=toybox map image paths, they do not assign values.
_ASSIGNED = re.compile(
    r"(?i)(?<![A-Za-z0-9/.])(?:[A-Za-z0-9]+[_-])?"
    r"(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token)(?![A-Za-z0-9])"
    r"\s*[:=]\s*[\"']?([^\s\"'#;,]{6,})")
_PLACEHOLDER = re.compile(r"^(\$\{?\w+\}?|<[^>]*>|%\w+%|x{3,}|\*{3,}|example|placeholder|none|null)$",
                          re.IGNORECASE)
_PEM_TEXT = re.compile(r"-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----")
_SKIP_NAMES = ("shadow", "passwd", "group")  # account files are checked by the hardening checks


def redact(value: str) -> str:
    return f"{value[:4]}… ({len(value)} characters)"


def scan_texts(texts: list[tuple[str, str]]) -> list[SecretFinding]:
    """texts: (image path, file text). One finding per kind per file."""
    found: dict[tuple[str, str], SecretFinding] = {}
    for path, text in texts:
        if path.rsplit("/", 1)[-1] in _SKIP_NAMES:
            continue
        for m in _PEM_TEXT.finditer(text):
            kind = (m.group(1).strip() + " PRIVATE KEY").strip()
            found.setdefault((path, kind), SecretFinding(path, kind))
        for kind, rx in _TOKENS:
            for m in rx.finditer(text):
                found.setdefault((path, kind), SecretFinding(path, kind, redact(m.group(1))))
        for m in _ASSIGNED.finditer(text):
            value = m.group(2)
            if _PLACEHOLDER.match(value) or any(rx.search(value) for _, rx in _TOKENS):
                continue  # placeholders, and tokens already reported under their own kind
            kind = f"Credential in configuration ({m.group(1).lower()})"
            found.setdefault((path, kind), SecretFinding(path, kind, f"{m.group(1)}={redact(value)}"))
    return sorted(found.values(), key=lambda s: (s.image_path, s.kind))


def merge(*groups: list[SecretFinding]) -> list[SecretFinding]:
    out: dict[tuple[str, str], SecretFinding] = {}
    for g in groups:
        for s in g:
            out.setdefault((s.image_path.lstrip("/"), s.kind), s)
    return sorted(out.values(), key=lambda s: (s.image_path, s.kind))
