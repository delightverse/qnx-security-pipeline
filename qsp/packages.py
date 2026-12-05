"""Index the QNX SDP package database (<sdp>/.packages/metadata/<id>/<version>/).

Each package directory holds:
  ResourceDescriptor.afd  JSON: id, name, description, version, authorName
  AssetDescriptor.json    JSON: every installed file with size and SHA-512
  buildinfo               KEY=VALUE: CI job name, git URL and commit
  package.sig             signature over AssetDescriptor.json (checked elsewhere)
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

_OSR_JOB_RE = re.compile(r"^OSR-(?P<name>.+?)-git_")


@dataclass(frozen=True)
class Asset:
    rel_path: str  # relative to the SDP root, e.g. target/qnx/x86_64/usr/sbin/sshd
    sha512_b64: str
    size: int


@dataclass(frozen=True)
class Package:
    id: str
    version: str
    name: str
    description: str
    author: str
    job_name: str
    vcs_url: str
    vcs_commit: str
    meta_dir: Path

    @property
    def upstream_name(self) -> str | None:
        """Open-source components are built by QNX CI jobs named OSR-<project>-git_..."""
        m = _OSR_JOB_RE.match(self.job_name)
        return m.group("name").lower() if m else None

    @property
    def is_third_party(self) -> bool:
        return self.upstream_name is not None


def _read_kv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            key, sep, val = line.partition("=")
            if sep:
                out[key.strip()] = val.strip()
    return out


def _read_json(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


class PackageIndex:
    """Maps SDP-relative file paths to the package (and asset record) that installed them."""

    def __init__(self, sdp_root: Path) -> None:
        self.sdp_root = sdp_root.resolve()
        self.packages: list[Package] = []
        self._by_path: dict[str, tuple[Package, Asset]] = {}
        self.warnings: list[str] = []
        self._load()

    def _load(self) -> None:
        meta_root = self.sdp_root / ".packages" / "metadata"
        if not meta_root.is_dir():
            raise FileNotFoundError(f"no package database at {meta_root}")
        for ver_dir in sorted(p for p in meta_root.glob("*/*") if p.is_dir()):
            rd = _read_json(ver_dir / "ResourceDescriptor.afd")
            ad = _read_json(ver_dir / "AssetDescriptor.json")
            if not rd or not ad:
                self.warnings.append(f"skipped unreadable package metadata: {ver_dir}")
                continue
            bi = _read_kv(ver_dir / "buildinfo")
            pkg = Package(
                id=str(rd.get("id", ver_dir.parent.name)),
                version=str(rd.get("version", ver_dir.name)),
                name=str(rd.get("name", "")),
                description=str(rd.get("description", "")),
                author=str(rd.get("authorName", "")),
                job_name=bi.get("JOB_NAME", ""),
                vcs_url=bi.get("GIT_URL", ""),
                vcs_commit=bi.get("GIT_COMMIT", ""),
                meta_dir=ver_dir,
            )
            self.packages.append(pkg)
            for a in ad.get("assets", []):
                if not isinstance(a, dict) or a.get("meta") == "true":
                    continue
                name = str(a.get("name", ""))
                digest = str(a.get("digestSHA512", ""))
                if not name or not digest:
                    continue
                try:
                    size = int(a.get("size", -1))
                except (TypeError, ValueError):
                    size = -1
                prev = self._by_path.get(name)
                # Host-tool packages for different build hosts (Linux, Windows) ship the
                # same headers; that is not about the target image, so not worth a warning.
                both_host = prev is not None and ".host." in prev[0].id and ".host." in pkg.id
                if prev is not None and prev[0].id != pkg.id and not both_host:
                    self.warnings.append(f"{name} claimed by {prev[0].id} and {pkg.id}")
                self._by_path[name] = (pkg, Asset(name, digest, size))

    def lookup(self, host_path: Path) -> tuple[Package, Asset] | None:
        """Find the package record for a host file inside the SDP.

        Symlinks are resolved first: the real file's record is the one whose digest
        describes the bytes that end up in the image. The link's own record is only
        a fallback.
        """
        for candidate in (host_path.resolve(), host_path.absolute()):
            try:
                rel = candidate.relative_to(self.sdp_root).as_posix()
            except ValueError:
                continue
            hit = self._by_path.get(rel)
            if hit is not None:
                return hit
        return None


def sha512_b64(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return base64.b64encode(h.digest()).decode("ascii")


def sha256_hex(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
