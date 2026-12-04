"""Resolve the upstream version of third-party (open-source) QNX packages.

QNX package versions are QNX's own numbering (e.g. unbound is 0.6.0), so they
are not usable for vulnerability lookups. Resolution order, never guessing:

  1. a version in the package description, e.g. "(3.0.22)"
  2. a version string compiled into one of the package's binaries
  3. the QNX package version, only for projects known to keep upstream numbering
  4. otherwise: unknown (reported, never silently filled in)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from .packages import Package

# Known upstream projects: CPE vendor/product and the version string their
# binaries carry. Unknown projects fall back to a generic "<name> <version>" probe.
UPSTREAM: dict[str, dict[str, str]] = {
    "openssl": {"cpe": "openssl:openssl", "regex": r"\bOpenSSL (\d+\.\d+\.\d+[a-z]?)\b"},
    "openssh": {"cpe": "openbsd:openssh", "regex": r"\bOpenSSH_(\d+\.\d+(?:p\d+)?)"},
    "unbound": {"cpe": "nlnetlabs:unbound", "regex": r"\bunbound[ /-](\d+\.\d+\.\d+)\b"},
    "zlib": {"cpe": "zlib:zlib", "regex": r"\b(?:deflate|inflate) (\d+\.\d+\.\d+(?:\.\d+)?) Copyright"},
    "curl": {"cpe": "haxx:curl", "regex": r"\blibcurl/(\d+\.\d+\.\d+)"},
    "sqlite": {"cpe": "sqlite:sqlite", "regex": r"\b(3\.\d+\.\d+)\b(?= \d{4}-\d{2}-\d{2})"},
    "tcpdump": {"cpe": "tcpdump:tcpdump", "regex": r"\btcpdump version (\d+\.\d+\.\d+)"},
    "libtiff": {"cpe": "libtiff:libtiff", "regex": r"LIBTIFF, Version (\d+\.\d+\.\d+)"},
    "zstd": {"cpe": "facebook:zstandard", "regex": r"\bv(1\.\d+\.\d+)\b"},
    "expat": {"cpe": "libexpat_project:libexpat", "regex": r"\bexpat_(\d+\.\d+\.\d+)"},
    # QNX packages libxml2 under its upstream number (seen: package 2.15.2, so.16).
    "libxml2": {"cpe": "xmlsoft:libxml2", "regex": r"\blibxml2[ -](\d+\.\d+\.\d+)", "pkg_version": "yes"},
}

_DESC_VERSION_RE = re.compile(r"\((\d+(?:\.\d+){1,3}[a-z]?\d*)\)")
_MAX_SCAN_BYTES = 64 * 1024 * 1024
_PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{4,}")


@dataclass(frozen=True)
class Resolved:
    version: str | None
    source: str  # "package-description" | "binary-string" | "unknown"
    evidence: str = ""


def _strings(path: Path) -> str:
    try:
        if path.stat().st_size > _MAX_SCAN_BYTES:
            return ""
        data = path.read_bytes()
    except OSError:
        return ""
    return "\n".join(m.group().decode("ascii") for m in _PRINTABLE_RUN.finditer(data))


def _regex_for(name: str) -> re.Pattern[str]:
    known = UPSTREAM.get(name)
    if known:
        return re.compile(known["regex"])
    return re.compile(rf"\b{re.escape(name)}[ _/-]v?(\d+\.\d+(?:\.\d+)?)\b", re.IGNORECASE)


def resolve(pkg: Package, binaries: list[Path]) -> Resolved:
    m = _DESC_VERSION_RE.search(pkg.description)
    if m:
        return Resolved(m.group(1), "package-description", pkg.description)

    name = pkg.upstream_name or ""
    rx = _regex_for(name)
    for b in sorted(binaries):
        hit = rx.search(_strings(b))
        if hit:
            return Resolved(hit.group(1), "binary-string", f"{b.name}: {hit.group(0)}")
    if UPSTREAM.get(name, {}).get("pkg_version"):
        pv = re.match(r"(\d+\.\d+\.\d+)", pkg.version)
        if pv:
            return Resolved(pv.group(1), "package-version", f"QNX package version {pkg.version}")
    return Resolved(None, "unknown")


def cpe_for(name: str, version: str) -> str | None:
    known = UPSTREAM.get(name)
    if not known:
        return None
    vendor, product = known["cpe"].split(":")
    ver, update = version, "*"
    if name == "openssh":
        m = re.fullmatch(r"(\d+\.\d+)(p\d+)?", version)
        if m:
            ver, update = m.group(1), (m.group(2) or "*")
    return f"cpe:2.3:a:{vendor}:{product}:{ver}:{update}:*:*:*:*:*:*"
