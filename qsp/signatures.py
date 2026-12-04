"""Verify QNX's signatures on SDP package records.

Each package directory holds package.sig (JSON):
  signature  base64 raw ECDSA signature: r || s, 66 bytes each (P-521)
  path       the signed file, relative to the SDP root (AssetDescriptor.json)
  algorithm  "ECDSA 521-bit SHA-512"
  publickey  hex uncompressed P-521 point (04 || X || Y, 133 bytes)

AssetDescriptor.json holds the SHA-512 of every installed file, so a valid
signature extends trust from the signer to each file we hash.

The key inside package.sig proves nothing on its own (a forger would include
their own), so results report the signing key's fingerprint and can be checked
against a list of trusted fingerprints.

Verification uses the system openssl command: Python's standard library has no
ECDSA, and this keeps the tool dependency-free.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

# DER prefix of a SubjectPublicKeyInfo for an uncompressed P-521 key:
# SEQUENCE { SEQUENCE { id-ecPublicKey, secp521r1 }, BIT STRING (0 unused bits) ... }
_SPKI_P521_PREFIX = bytes.fromhex("30819b301006072a8648ce3d020106052b81040023038186" "00")
_P521_POINT_LEN = 133

# Package-signing keys trusted by default (SHA-256 of the raw public key).
# Trust on first use: this is the key that signed every package record in a
# QNX SDP 8.0.5 installation (87 of 87 records checked, December 2026). QNX does
# not, to our knowledge, publish this fingerprint; replace or extend it with
# --trusted-key if your SDP is signed with another key.
KNOWN_QNX_KEYS: dict[str, str] = {
    "3c39cc91e5da80bef7b54543b6012da554e0b8a393a1b27b9d47d6a8bb976952":
        "QNX SDP 8.0 package-signing key (seen in SDP 8.0.5)",
}
_P521_SCALAR_LEN = 66


@dataclass(frozen=True)
class SigResult:
    status: str  # valid | invalid | missing | malformed | unsupported
    key_fingerprint: str = ""  # SHA-256 of the raw public key, hex
    detail: str = ""


def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _der_int(raw: bytes) -> bytes:
    v = raw.lstrip(b"\x00") or b"\x00"
    if v[0] & 0x80:
        v = b"\x00" + v
    return b"\x02" + _der_len(len(v)) + v


def raw_to_der_signature(raw: bytes) -> bytes:
    """Convert a raw r||s P-521 signature to DER (SEQUENCE of two INTEGERs)."""
    if len(raw) != 2 * _P521_SCALAR_LEN:
        raise ValueError(f"expected {2 * _P521_SCALAR_LEN}-byte signature, got {len(raw)}")
    body = _der_int(raw[:_P521_SCALAR_LEN]) + _der_int(raw[_P521_SCALAR_LEN:])
    return b"\x30" + _der_len(len(body)) + body


def point_to_pem(point: bytes) -> bytes:
    if len(point) != _P521_POINT_LEN or point[0] != 0x04:
        raise ValueError("expected an uncompressed P-521 public key")
    der = _SPKI_P521_PREFIX + point
    b64 = base64.encodebytes(der).replace(b"\n", b"")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return b"-----BEGIN PUBLIC KEY-----\n" + b"\n".join(lines) + b"\n-----END PUBLIC KEY-----\n"


def fingerprint(point: bytes) -> str:
    return hashlib.sha256(point).hexdigest()


def openssl_available() -> bool:
    return shutil.which("openssl") is not None


def _verify(pem: bytes, der_sig: bytes, data_path: Path) -> bool:
    with tempfile.TemporaryDirectory(prefix="qsp-sig-") as d:
        key, sig = Path(d) / "key.pem", Path(d) / "sig.der"
        key.write_bytes(pem)
        sig.write_bytes(der_sig)
        proc = subprocess.run(
            ["openssl", "dgst", "-sha512", "-verify", str(key), "-signature", str(sig), str(data_path)],
            capture_output=True, text=True, timeout=30, check=False,
        )
    return proc.returncode == 0 and "Verified OK" in proc.stdout


def verify_package(sdp_root: Path, meta_dir: Path) -> SigResult:
    sig_file = meta_dir / "package.sig"
    if not sig_file.is_file():
        return SigResult("missing", detail="no package.sig")
    try:
        doc = json.loads(sig_file.read_text(encoding="utf-8"))
        algorithm = str(doc["algorithm"])
        raw = base64.b64decode(str(doc["signature"]), validate=True)
        point = bytes.fromhex(str(doc["publickey"]))
        rel = str(doc["path"])
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError, binascii.Error) as exc:
        return SigResult("malformed", detail=f"unreadable package.sig: {exc}")

    if algorithm != "ECDSA 521-bit SHA-512":
        return SigResult("unsupported", detail=f"algorithm {algorithm!r}")
    signed = (sdp_root / rel).resolve()
    # The signed file must be this package's own descriptor, inside the SDP.
    if signed != (meta_dir / "AssetDescriptor.json").resolve():
        return SigResult("malformed", detail=f"signature covers unexpected file {rel}")
    try:
        der = raw_to_der_signature(raw)
        pem = point_to_pem(point)
    except ValueError as exc:
        return SigResult("malformed", fingerprint(point) if point else "", str(exc))

    fpr = fingerprint(point)
    if not openssl_available():
        return SigResult("unsupported", fpr, "openssl not found")
    return SigResult("valid" if _verify(pem, der, signed) else "invalid", fpr)
