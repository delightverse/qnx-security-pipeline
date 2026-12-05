"""Sign and verify the files the pipeline produces (SBOM, report), so customers can
check they came from your pipeline unchanged.

Uses the system openssl with an EC or RSA key and SHA-256, writing a DER signature
next to the file (FILE.sig). Anyone can verify without this tool:

    openssl dgst -sha256 -verify signing-public.pem -signature sbom.cdx.json.sig sbom.cdx.json

Create a key once and keep the private half out of the repository:

    openssl ecparam -name prime256v1 -genkey -noout -out signing.key
    openssl ec -in signing.key -pubout -out signing-public.pem
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from .signatures import openssl_available


class SigningError(RuntimeError):
    pass


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    if not openssl_available():
        raise SigningError("openssl not found")
    return subprocess.run(["openssl", *args], capture_output=True, text=True, timeout=60, check=False)


def sign(path: Path, key: Path, out: Path | None = None) -> Path:
    sig = out or path.with_name(path.name + ".sig")
    proc = _run(["dgst", "-sha256", "-sign", str(key), "-out", str(sig), str(path)])
    if proc.returncode != 0:
        raise SigningError(f"signing {path} failed: {proc.stderr.strip() or proc.stdout.strip()}")
    return sig


def verify(path: Path, public_key: Path, sig: Path | None = None) -> bool:
    signature = sig or path.with_name(path.name + ".sig")
    if not signature.is_file():
        raise SigningError(f"no signature file {signature}")
    proc = _run(["dgst", "-sha256", "-verify", str(public_key), "-signature", str(signature), str(path)])
    return proc.returncode == 0 and "Verified OK" in proc.stdout
