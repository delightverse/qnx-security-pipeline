from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path

from qsp.__main__ import EXIT_INTEGRITY, EXIT_OK, main
from qsp.buildfile import parse_build_dir, parse_text
from qsp.packages import Package, PackageIndex
from qsp.sbom import analyse, to_cyclonedx
from qsp.versions import cpe_for, resolve
from tests import fake_sdp


class BuildfileTests(unittest.TestCase):
    def test_kinds(self) -> None:
        text = """\
[uid=0]
bin/a=usr/bin/a   # trailing comment
bin/b
[perms=444] etc/c={
x = ${VAR} { nested }
}
[type=link] bin/sh=ksh
[type=dir] var/x
etc/d={ one line }
bin/e
"""
        kinds = [(e.kind, e.target, e.source) for e in parse_text(text, "t.build")]
        self.assertEqual(kinds, [
            ("file", "bin/a", "usr/bin/a"),
            ("file", "bin/b", "bin/b"),
            ("inline", "etc/c", ""),
            ("link", "bin/sh", "ksh"),
            ("dir", "var/x", ""),
            ("inline", "etc/d", ""),
            ("file", "bin/e", "bin/e"),
        ])

    def test_sticky_defaults(self) -> None:
        text = (
            "[type=link]\nbin/cp=toybox\n[perms=755] bin/mv=toybox\n[type=file]\nbin/x=y\n"
            "[type=hlink] bin/ascii=toybox\n"
        )
        kinds = [(e.kind, e.target) for e in parse_text(text, "t.build")]
        self.assertEqual(
            kinds, [("link", "bin/cp"), ("link", "bin/mv"), ("file", "bin/x"), ("link", "bin/ascii")]
        )


class SbomTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.sdp, self.build, self.fp = fake_sdp.make(self.root)
        os.environ["SOURCE_DATE_EPOCH"] = "1764806400"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _analyse(self):
        idx = PackageIndex(self.sdp)
        return analyse(parse_build_dir(self.build), idx, self.build, "x86_64")

    def test_file_classification(self) -> None:
        a = self._analyse()
        status = {f.image_path: f.status for f in a.files}
        self.assertEqual(status["bin/sshd"], "verified")
        self.assertEqual(status["lib/libcrypto.so"], "verified")  # via symlink
        self.assertEqual(status["bin/tampered"], "mismatch")
        self.assertEqual(status["bin/qnxci-hello"], "first-party")
        self.assertEqual(status["etc/passwd"], "generated")
        self.assertEqual(status["bin/notthere"], "missing")
        self.assertEqual(status["var/ssh/ssh_host_ed25519_key"], "generated")  # project dir
        self.assertEqual(status["lib/libxml2.so.16"], "verified")  # link -> real file's record
        self.assertTrue({f.image_path: f for f in a.files}["lib/libxml2.so.16"].via_link)
        self.assertEqual(a.counts["inline"], 1)
        self.assertEqual(a.counts["link"], 2)  # one explicit, one from sticky default
        self.assertEqual(a.counts["dir"], 1)

    def test_versions(self) -> None:
        bom = to_cyclonedx(self._analyse(), "test", "qnx805")
        comps = {c["name"]: c for c in bom["components"]}
        self.assertEqual(comps["openssl"]["version"], "3.0.22")
        self.assertEqual(comps["openssh"]["version"], "10.4p1")
        self.assertEqual(comps["openssh"]["cpe"], "cpe:2.3:a:openbsd:openssh:10.4:p1:*:*:*:*:*:*")
        self.assertNotIn("version", comps["unbound"])  # never guessed
        props = {p["name"]: p["value"] for p in comps["unbound"]["properties"]}
        self.assertEqual(props["qsp:version-source"], "unknown")
        q = comps["com.qnx.qnx800.target.utils.base.p"]
        self.assertEqual(q["version"], "0.0.1.00135T202311191043L")
        self.assertTrue(q["purl"].startswith("pkg:generic/qnx/"))

    def test_deterministic(self) -> None:
        a = to_cyclonedx(self._analyse(), "test", "qnx805")
        b = to_cyclonedx(self._analyse(), "test", "qnx805")
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))
        self.assertEqual(a["metadata"]["timestamp"], "2025-12-04T00:00:00Z")

    def test_cli_strict_fails_on_mismatch(self) -> None:
        out = self.root / "sbom.json"
        args = ["sbom", "--sdp", str(self.sdp), "--build-dir", str(self.build), "-o", str(out)]
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(args), EXIT_OK)
            self.assertEqual(main(args + ["--strict"]), EXIT_INTEGRITY)
        self.assertEqual(json.loads(out.read_text())["bomFormat"], "CycloneDX")


class VersionTests(unittest.TestCase):
    def _pkg(self, job: str, version: str, desc: str = "x") -> Package:
        return Package("id", version, "n", desc, "a", job, "", "", Path("."))

    def test_qnx_stamp_is_not_upstream(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            b = Path(d) / "iperf3"
            b.write_bytes(b"\x00iperf3/0.5.0\x00")
            r = resolve(self._pkg("OSR-iperf3-git_x", "0.5.0.00005T2026"), [b])
            self.assertEqual((r.version, r.source), (None, "unknown"))
            b.write_bytes(b"\x00iperf 3.19.1 (cJSON 1.7.15)\x00")
            r = resolve(self._pkg("OSR-iperf3-git_x", "0.5.0.00005T2026"), [b])
            self.assertEqual(r.version, "3.19.1")

    def test_package_version_modes(self) -> None:
        r = resolve(self._pkg("OSR-less-git_x", "0.0.670.00040T2025"), [])
        self.assertEqual((r.version, r.source), ("670", "package-version"))
        r = resolve(self._pkg("OSR-toybox-git_x", "0.8.11.00051T2026"), [])
        self.assertEqual(r.version, "0.8.11")
        r = resolve(self._pkg("OSR-somethingelse-git_x", "1.2.3.0001T2026"), [])
        self.assertIsNone(r.version)  # unchecked projects never use package numbering


class CpeTests(unittest.TestCase):
    def test_ncurses_patch_date_is_update(self) -> None:
        self.assertEqual(cpe_for("ncurses", "6.4.20230506"),
                         "cpe:2.3:a:gnu:ncurses:6.4:20230506:*:*:*:*:*:*")

    def test_unknown_project_has_no_cpe(self) -> None:
        self.assertIsNone(cpe_for("someproject", "1.0"))

    def test_openssl(self) -> None:
        self.assertEqual(cpe_for("openssl", "3.0.22"), "cpe:2.3:a:openssl:openssl:3.0.22:*:*:*:*:*:*:*")


if __name__ == "__main__":
    unittest.main()
