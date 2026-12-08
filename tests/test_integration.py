"""Policy file, SARIF output and report schema: the integration surface."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from qsp.__main__ import EXIT_ERROR, EXIT_OK, EXIT_POLICY, main
from qsp.policy import PolicyError, load
from qsp.report import build, to_json
from qsp.sarif import to_sarif
from tests.test_report import GRYPE, SBOM

ROOT = Path(__file__).resolve().parent.parent


class PolicyTests(unittest.TestCase):
    def _write(self, text: str) -> Path:
        d = Path(tempfile.mkdtemp())
        p = d / "qsp-policy.toml"
        p.write_text(text)
        return p

    def test_valid_policy(self) -> None:
        p = load(self._write('[gate]\nfail_on = "high"\nfail_on_secrets = true\n'
                             '[trust]\nkeys = ["' + "ab" * 32 + '"]\n[vex]\nfiles = ["v.json"]\n'))
        self.assertEqual((p.fail_on, p.fail_on_secrets, p.fail_on_hardening), ("high", True, "none"))
        self.assertEqual(p.vex_files[0].name, "v.json")

    def test_typos_and_bad_values_are_errors(self) -> None:
        for text in ('[gate]\nfail_onn = "high"\n', '[gates]\n', '[gate]\nfail_on = "severe"\n',
                     '[gate]\nfail_on_secrets = "yes"\n', '[trust]\nkeys = ["short"]\n', "not toml ="):
            with self.subTest(text=text), self.assertRaises(PolicyError):
                load(self._write(text))

    def test_rescan_released_sbom_without_files_report(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, doc in (("sbom.json", SBOM), ("grype.json", GRYPE)):
                (root / name).write_text(json.dumps(doc))
            pol = root / "p.toml"
            pol.write_text('[gate]\nfail_on = "kev"\nfail_on_secrets = true\nfail_on_hardening = "high"\n')
            args = ["report", "--sbom", str(root / "sbom.json"), "--grype", str(root / "grype.json"),
                    "-o", str(root / "r.html"), "--json", str(root / "r.json"), "--policy", str(pol)]
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                self.assertEqual(main(args), EXIT_POLICY)  # the KEV in the data still blocks
            self.assertIn("vulnerabilities only", err.getvalue())
            r = json.loads((root / "r.json").read_text())
            self.assertTrue(r["findings"])

    def test_cli_policy_and_override(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, doc in (("sbom.json", SBOM), ("files.json", {"counts": {}}), ("grype.json", GRYPE)):
                (root / name).write_text(json.dumps(doc))
            pol = root / "p.toml"
            pol.write_text('[gate]\nfail_on = "kev"\n')
            args = ["report", "--sbom", str(root / "sbom.json"), "--files", str(root / "files.json"),
                    "--grype", str(root / "grype.json"), "-o", str(root / "r.html"),
                    "--sarif", str(root / "r.sarif"), "--policy", str(pol)]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), EXIT_POLICY)                     # KEV in the data
                self.assertEqual(main(args + ["--fail-on", "none"]), EXIT_OK)  # flag overrides file
                pol.write_text('[gate]\nfail_on = "sometimes"\n')
                self.assertEqual(main(args), EXIT_ERROR)
            sarif = json.loads((root / "r.sarif").read_text())
            self.assertEqual(sarif["version"], "2.1.0")


class SarifTests(unittest.TestCase):
    def test_results_rules_and_fingerprints(self) -> None:
        files = {"counts": {"mismatch": 1},
                 "hardening": [{"id": "QSP-H001", "severity": "high", "title": "qconn starts at boot",
                                "location": "startup.sh (line 3)", "evidence": "qconn", "fix": "remove"}],
                 "signatures": {"problems": [{"package": "com.qnx.x", "status": "invalid", "detail": ""}]}}
        r = build(SBOM, files, GRYPE, [])
        run = to_sarif(r, SBOM)["runs"][0]
        rule_ids = {x["id"] for x in run["tool"]["driver"]["rules"]}
        self.assertTrue({"CVE-0000-0001", "QSP-H001", "QSP-I001", "QSP-I002"} <= rule_ids)
        kev = next(x for x in run["results"] if x["ruleId"] == "CVE-0000-0001")
        self.assertEqual(kev["level"], "error")  # known-exploited is always an error
        hard = next(x for x in run["results"] if x["ruleId"] == "QSP-H001")
        self.assertEqual(hard["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
                         "image/startup.sh")
        # Same input, same fingerprints: code scanning tracks findings across builds.
        again = to_sarif(build(SBOM, files, GRYPE, []), SBOM)["runs"][0]["results"]
        self.assertEqual([x["partialFingerprints"] for x in run["results"]],
                         [x["partialFingerprints"] for x in again])


class SchemaTests(unittest.TestCase):
    def test_report_json_matches_schema_contract(self) -> None:
        schema = json.loads((ROOT / "schemas" / "report.schema.json").read_text())
        doc = to_json(build(SBOM, {"counts": {}}, GRYPE, []))
        self.assertEqual(doc["schema_version"], schema["properties"]["schema_version"]["const"])
        missing = [k for k in schema["required"] if k not in doc]
        self.assertEqual(missing, [])
        undocumented = [k for k in doc if k not in schema["properties"]]
        self.assertEqual(undocumented, [], "document new report.json fields in the schema")
        for f in doc["findings"]:
            self.assertTrue(set(schema["properties"]["findings"]["items"]["required"]) <= set(f))


if __name__ == "__main__":
    unittest.main()
