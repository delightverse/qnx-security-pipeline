from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from qsp.__main__ import EXIT_OK, EXIT_POLICY, main
from qsp.remediation import plan, version_key
from qsp.report import build, coverage_from_sbom, parse_grype, policy_violations
from qsp.report_html import render
from qsp.secrets import scan_files

# Synthetic Grype output (invented IDs), shaped like Grype's JSON.
GRYPE = {
    "matches": [
        {"vulnerability": {"id": "CVE-0000-0003", "severity": "Low", "risk": 0.1,
                           "dataSource": "https://example.invalid/3", "fix": {"versions": ["1.1"]}},
         "artifact": {"name": "openssl", "version": "1.0"}},
        {"vulnerability": {"id": "CVE-0000-0002", "severity": "High", "risk": 0.5,
                           "epss": [{"epss": 0.02, "percentile": 0.9}],
                           "cvss": [{"metrics": {"baseScore": 8.1}}],
                           "description": "<script>alert(1)</script>",
                           "dataSource": "javascript:alert(1)"},
         "artifact": {"name": "openssh", "version": "10.4p1"}},
        {"vulnerability": {"id": "CVE-0000-0001", "severity": "Medium", "risk": 0.05,
                           "knownExploited": [{"dateAdded": "2026-11-09"}]},
         "artifact": {"name": "openssh", "version": "10.4p1"}},
        {"vulnerability": {"id": "CVE-0000-0001", "severity": "Medium"},  # duplicate matcher hit
         "artifact": {"name": "openssh", "version": "10.4p1"}},
    ]
}

SBOM = {
    "metadata": {"component": {"name": "img", "properties": [{"name": "qsp:sdp", "value": "qnx805"}]}},
    "components": [
        {"name": "openssl", "version": "1.0", "cpe": "cpe:2.3:a:openssl:openssl:1.0:*:*:*:*:*:*:*",
         "properties": [{"name": "qsp:version-source", "value": "package-description"}]},
        {"name": "unbound", "properties": [{"name": "qsp:version-source", "value": "unknown"}]},
        {"name": "zlib", "version": "1.3",
         "properties": [{"name": "qsp:version-source", "value": "binary-string"}]},
        {"name": "com.qnx.qnx800.target.x", "version": "0.1", "properties": []},
    ],
}


class ReportTests(unittest.TestCase):
    def test_ranking_kev_first_and_dedup(self) -> None:
        ids = [f.id for f in parse_grype(GRYPE)]
        self.assertEqual(ids, ["CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"])
        high = parse_grype(GRYPE)[1]
        self.assertEqual(high.cvss, 8.1)
        self.assertEqual(high.url, "")  # non-http link dropped

    def test_coverage(self) -> None:
        cov = {c.component: c for c in coverage_from_sbom(SBOM)}
        self.assertTrue(cov["openssl"].scanned)
        self.assertEqual(cov["unbound"].reason, "upstream version unknown")
        self.assertEqual(cov["zlib"].reason, "no CPE mapping yet")
        self.assertNotIn("com.qnx.qnx800.target.x", cov)

    def test_html_escapes_untrusted_text(self) -> None:
        r = build(SBOM, {"counts": {"verified": 3}}, GRYPE, [])
        page = render(r, "2026-01-01 00:00 UTC")
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("javascript:", page)

    def test_version_order(self) -> None:
        vs = ["10.6p2", "10.4p1", "10.6", "10.5"]
        self.assertEqual(sorted(vs, key=version_key), ["10.4p1", "10.5", "10.6", "10.6p2"])
        self.assertLess(version_key("1.1.1zj"), version_key("1.1.1zk"))
        self.assertLess(version_key("3.0.9"), version_key("3.0.22"))

    def test_plan_prefers_installed_branch(self) -> None:
        g = {"matches": [
            {"vulnerability": {"id": "A", "severity": "High",
                               "fix": {"versions": ["1.1.1zk", "*3.0.24", "3.5.10"]}},
             "artifact": {"name": "openssl", "version": "3.0.22"}},
            {"vulnerability": {"id": "B", "severity": "Low", "fix": {"versions": ["3.0.23", "3.4.8"]}},
             "artifact": {"name": "openssl", "version": "3.0.22"}},
            {"vulnerability": {"id": "C", "severity": "Low", "fix": {"versions": []}},
             "artifact": {"name": "openssl", "version": "3.0.22"}},
        ]}
        [up] = plan(parse_grype(g))
        self.assertEqual(up.target, "3.0.24")
        self.assertEqual(sorted(f.id for f in up.resolves), ["A", "B"])
        self.assertEqual([f.id for f in up.unresolved], ["C"])

    def test_policy(self) -> None:
        r = build(SBOM, {"counts": {}}, GRYPE, [])
        self.assertEqual(policy_violations(r, "none", False), [])
        self.assertEqual(len(policy_violations(r, "kev", False)), 1)
        self.assertIn("2 findings", policy_violations(r, "high", False)[0])  # high + KEV

    def test_secret_detection_and_cli(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            key = root / "k"
            key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n")
            pub = root / "p"
            pub.write_text("ssh-ed25519 AAAA\n")
            files = {"counts": {"verified": 1},
                     "hardening": [{"id": "QSP-H001", "severity": "high", "title": "<b>qconn</b>",
                                    "location": "startup.sh", "evidence": "qconn", "fix": "remove"}],
                     "files": [
                {"image_path": "var/ssh/key", "host_path": str(key), "status": "generated"},
                {"image_path": "var/ssh/key.pub", "host_path": str(pub), "status": "generated"},
                {"image_path": "lib/x", "host_path": str(key), "status": "verified"},  # package file
            ]}
            found = scan_files(files["files"])
            self.assertEqual([(s.image_path, s.kind) for s in found],
                             [("var/ssh/key", "OPENSSH PRIVATE KEY")])

            for name, doc in (("sbom.json", SBOM), ("files.json", files), ("grype.json", GRYPE)):
                (root / name).write_text(json.dumps(doc))
            args = ["report", "--sbom", str(root / "sbom.json"), "--files", str(root / "files.json"),
                    "--grype", str(root / "grype.json"), "-o", str(root / "r.html"),
                    "--json", str(root / "r.json")]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), EXIT_OK)
                self.assertEqual(main(args + ["--fail-on-secrets"]), EXIT_POLICY)
                self.assertEqual(main(args + ["--fail-on-hardening", "high"]), EXIT_POLICY)
            self.assertEqual(json.loads((root / "r.json").read_text())["counts"]["kev"], 1)
            page = (root / "r.html").read_text()
            self.assertIn("&lt;b&gt;qconn&lt;/b&gt;", page)  # hardening text is escaped


if __name__ == "__main__":
    unittest.main()
