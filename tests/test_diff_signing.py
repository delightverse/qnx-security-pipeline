from __future__ import annotations

import contextlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from qsp.__main__ import EXIT_INTEGRITY, EXIT_OK, EXIT_POLICY, main
from qsp.diff import compare, new_risk, to_markdown
from qsp.signatures import openssl_available


def _sbom(*comps: tuple[str, str, bool]) -> dict[str, object]:
    """(name, version, open_source)"""
    out = []
    for name, ver, oss in comps:
        props = [{"name": "qsp:version-source", "value": "binary-string"}] if oss else \
                [{"name": "qsp:package-id", "value": name}, {"name": "qsp:package-version", "value": ver}]
        out.append({"name": name, "version": ver, "properties": props})
    return {"components": out}


OLD = _sbom(("openssl", "3.0.22", True), ("com.qnx.qnx800.target.a", "0.1.0", False), ("zlib", "1.3", True))
NEW = _sbom(("openssl", "3.0.24", True), ("com.qnx.qnx800.target.a", "0.1.0", False), ("curl", "8.9.0", True))
OLD_REP = {"findings": [{"id": "CVE-1", "component": "openssl", "severity": "High", "kev": False},
                        {"id": "CVE-2", "component": "zlib", "severity": "Low", "kev": False}]}
NEW_REP = {"findings": [{"id": "CVE-3", "component": "curl", "severity": "Medium", "kev": False},
                        {"id": "CVE-4", "component": "curl", "severity": "Low", "kev": True}]}


class DiffTests(unittest.TestCase):
    def test_component_and_vulnerability_changes(self) -> None:
        d = compare(OLD, NEW, OLD_REP, NEW_REP)
        self.assertEqual(d.added, [("curl", "8.9.0")])
        self.assertEqual(d.removed, [("zlib", "1.3")])
        self.assertEqual(d.changed, [("openssl", "3.0.22", "3.0.24")])
        self.assertEqual([f["id"] for f in d.new_vulns], ["CVE-4", "CVE-3"])   # known-exploited first
        self.assertEqual(sorted(f["id"] for f in d.fixed_vulns), ["CVE-1", "CVE-2"])
        self.assertEqual([f["id"] for f in new_risk(d, "kev")], ["CVE-4"])
        self.assertEqual([f["id"] for f in new_risk(d, "high")], ["CVE-4"])   # KEV always counts
        self.assertEqual(len(new_risk(d, "medium")), 2)
        md = to_markdown(d, "v1", "v2")
        self.assertIn("| Changed | `openssl` | 3.0.22 → 3.0.24 |", md)
        self.assertIn("2 introduced, 2 fixed", md)

    def test_cli_gate_on_new_risk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            for name, doc in (("o.json", OLD), ("n.json", NEW), ("or.json", OLD_REP), ("nr.json", NEW_REP)):
                (d / name).write_text(json.dumps(doc))
            base = ["diff", str(d / "o.json"), str(d / "n.json"), "--markdown", str(d / "d.md")]
            reps = ["--old-report", str(d / "or.json"), "--new-report", str(d / "nr.json")]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(base), EXIT_OK)
                self.assertEqual(main(base + reps + ["--fail-on-new", "kev"]), EXIT_POLICY)
            self.assertIn("Added", (d / "d.md").read_text())


@unittest.skipUnless(openssl_available(), "openssl not installed")
class SigningTests(unittest.TestCase):
    def test_sign_verify_and_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            key, pub, sbom = d / "k.pem", d / "pub.pem", d / "sbom.json"
            subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
                            "-out", str(key)], check=True, capture_output=True)
            subprocess.run(["openssl", "ec", "-in", str(key), "-pubout", "-out", str(pub)],
                           check=True, capture_output=True)
            sbom.write_text('{"bomFormat": "CycloneDX"}\n')
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(["sign", "--key", str(key), str(sbom)]), EXIT_OK)
                self.assertEqual(main(["verify", "--key", str(pub), str(sbom)]), EXIT_OK)
                # Plain openssl verifies it too: no special tool needed by customers.
                out = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(pub), "-signature",
                                      str(sbom) + ".sig", str(sbom)], capture_output=True, text=True)
                self.assertIn("Verified OK", out.stdout)
                sbom.write_text('{"bomFormat": "CycloneDX", "tampered": true}\n')
                self.assertEqual(main(["verify", "--key", str(pub), str(sbom)]), EXIT_INTEGRITY)


if __name__ == "__main__":
    unittest.main()


class ArchCheckTest(unittest.TestCase):
    def test_wrong_arch_is_caught(self) -> None:
        import struct

        from tests import fake_sdp
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            sdp, build, fp = fake_sdp.make(root)
            bf = build / "system.build"
            bf.write_text(bf.read_text().replace("bin/tampered\n", ""))
            fp.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 3, 183) + b"\0" * 40)
            base = ["sbom", "--sdp", str(sdp), "--build-dir", str(build), "--project-dir", str(root),
                    "-o", str(root / "s.json"), "--strict", "--no-signatures"]
            cases = (("x86_64", EXIT_INTEGRITY, "your 1 programs"), ("aarch64le", EXIT_OK, None))
            for arch, want, why in cases:
                err = io.StringIO()
                with self.subTest(arch=arch), contextlib.redirect_stderr(err):
                    self.assertEqual(main(base + ["--arch", arch]), want)
                self.assertEqual(why is not None and why in err.getvalue(), why is not None)
            # The boot image's declaration picks the architecture when --arch is not given,
            # and catches a wrong --arch even with no programs of your own in the image.
            fp.write_bytes(b"not an ELF")
            (build / "ifs.build").write_text("[image=0x80000]\n[virtual=aarch64le,raw] .bootstrap = {\n}\n")
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(base), EXIT_OK)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(main(base + ["--arch", "x86_64"]), EXIT_INTEGRITY)
            self.assertIn("boot image declares aarch64le", err.getvalue())
