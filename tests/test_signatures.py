from __future__ import annotations

import base64
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from qsp.signatures import openssl_available, raw_to_der_signature, verify_package


def _der_to_raw(der: bytes) -> bytes:
    """Inverse of raw_to_der_signature, for building test fixtures."""
    i = 2 if der[1] < 0x80 else 2 + (der[1] & 0x7F)
    out = b""
    for _ in range(2):
        assert der[i] == 0x02
        n = der[i + 1]
        out += der[i + 2:i + 2 + n].lstrip(b"\x00").rjust(66, b"\x00")
        i += 2 + n
    return out


def _run(*args: str, data: bytes | None = None) -> bytes:
    return subprocess.run(args, input=data, capture_output=True, check=True).stdout


@unittest.skipUnless(openssl_available(), "openssl not installed")
class SignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.sdp = Path(self._tmp.name)
        self.key = self.sdp / "k.pem"
        _run("openssl", "ecparam", "-name", "secp521r1", "-genkey", "-noout", "-out", str(self.key))
        pub_der = _run("openssl", "ec", "-in", str(self.key), "-pubout", "-outform", "DER")
        self.point = pub_der[-133:]
        self.meta = self.sdp / ".packages" / "metadata" / "com.qnx.x" / "1.0"
        self.meta.mkdir(parents=True)
        self.desc = self.meta / "AssetDescriptor.json"
        self.desc.write_text('{"assets": []}\n')
        self._sign()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _sign(self, path: str | None = None, sig: str | None = None) -> None:
        der = _run("openssl", "dgst", "-sha512", "-sign", str(self.key), str(self.desc))
        raw = _der_to_raw(der)
        (self.meta / "package.sig").write_text(json.dumps({
            "signature": sig if sig is not None else base64.b64encode(raw).decode(),
            "path": path or ".packages/metadata/com.qnx.x/1.0/AssetDescriptor.json",
            "algorithm": "ECDSA 521-bit SHA-512",
            "publickey": self.point.hex().upper(),
        }))

    def test_valid(self) -> None:
        r = verify_package(self.sdp, self.meta)
        self.assertEqual(r.status, "valid")
        self.assertEqual(len(r.key_fingerprint), 64)

    def test_tampered_descriptor_is_invalid(self) -> None:
        self.desc.write_text('{"assets": [{"name": "evil"}]}\n')
        self.assertEqual(verify_package(self.sdp, self.meta).status, "invalid")

    def test_signature_for_another_file_is_rejected(self) -> None:
        self._sign(path=".packages/metadata/other/1.0/AssetDescriptor.json")
        self.assertEqual(verify_package(self.sdp, self.meta).status, "malformed")

    def test_garbage_and_missing(self) -> None:
        self._sign(sig="not base64!")
        self.assertEqual(verify_package(self.sdp, self.meta).status, "malformed")
        (self.meta / "package.sig").unlink()
        self.assertEqual(verify_package(self.sdp, self.meta).status, "missing")

    def test_der_encoding_handles_leading_zero_and_high_bit(self) -> None:
        raw = b"\x00" * 65 + b"\x80" + b"\x01" * 66
        der = raw_to_der_signature(raw)
        # r = 0x80 needs a leading 0x00; s is 66 bytes: body 4 + 68 = 72 = 0x48.
        self.assertEqual(der, bytes.fromhex("3048" "02020080" "0242") + b"\x01" * 66)


if __name__ == "__main__":
    unittest.main()


@unittest.skipUnless(openssl_available(), "openssl not installed")
class EndToEndSignatureTests(unittest.TestCase):
    def test_cli_pins_keys_and_gates(self) -> None:
        import contextlib
        import io
        import os

        from qsp.__main__ import EXIT_INTEGRITY, EXIT_OK, main
        from qsp.signatures import fingerprint
        from tests import fake_sdp

        os.environ["SOURCE_DATE_EPOCH"] = "0"
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sdp, build, _ = fake_sdp.make(root)
            # Drop the deliberately tampered file so only signatures decide the outcome.
            (build / "system.build").write_text(
                (build / "system.build").read_text().replace("bin/tampered\n", "")
            )
            key = root / "k.pem"
            _run("openssl", "ecparam", "-name", "secp521r1", "-genkey", "-noout", "-out", str(key))
            point = _run("openssl", "ec", "-in", str(key), "-pubout", "-outform", "DER")[-133:]
            for meta in sorted((sdp / ".packages" / "metadata").glob("*/*")):
                desc = meta / "AssetDescriptor.json"
                raw = _der_to_raw(_run("openssl", "dgst", "-sha512", "-sign", str(key), str(desc)))
                (meta / "package.sig").write_text(json.dumps({
                    "signature": base64.b64encode(raw).decode(),
                    "path": desc.relative_to(sdp).as_posix(),
                    "algorithm": "ECDSA 521-bit SHA-512", "publickey": point.hex()}))
            out, rep = root / "s.json", root / "r.json"
            base = ["sbom", "--sdp", str(sdp), "--build-dir", str(build), "-o", str(out),
                    "--report", str(rep), "--strict"]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(base + ["--trust-any-key"]), EXIT_OK)
                self.assertEqual(main(base + ["--trusted-key", fingerprint(point)]), EXIT_OK)
                # Default: only QNX's key is trusted, so the test key is rejected.
                self.assertEqual(main(base), EXIT_INTEGRITY)
            summary = json.loads(rep.read_text())["signatures"]
            self.assertEqual(set(summary["counts"]), {"untrusted"})
            props = {p["name"]: p["value"] for c in json.loads(out.read_text())["components"]
                     for p in c.get("properties", [])}
            self.assertEqual(props["qsp:signature"], "untrusted")
