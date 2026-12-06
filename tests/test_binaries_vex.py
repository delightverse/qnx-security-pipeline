from __future__ import annotations

import contextlib
import io
import json
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from qsp.__main__ import EXIT_ERROR, EXIT_OK, main
from qsp.elfcheck import inspect
from qsp.hardening import check_binaries
from qsp.report import parse_grype
from qsp.vex import VexError, apply, load
from tests.test_report import GRYPE, SBOM

SRC = ("#include <string.h>\n"
       "int main(int c, char **v){char b[32]; strcpy(b, c > 1 ? v[1] : \"x\"); return b[0];}\n")


def _elf32_be(gnu_stack_flags: int | None) -> bytes:
    """Minimal 32-bit big-endian executable: header + program headers only."""
    phdrs = [(3, 0, 0, 0, 0, 0, 4, 1)]  # PT_INTERP
    if gnu_stack_flags is not None:
        phdrs.append((0x6474E551, 0, 0, 0, 0, 0, gnu_stack_flags, 16))
    head = bytearray(52)
    head[:7] = b"\x7fELF\x01\x02\x01"
    struct.pack_into(">HHIIIIIHHHHHH", head, 16, 2, 8, 1, 0, 52, 0, 0, 52, 32, len(phdrs), 40, 0, 0)
    body = b"".join(struct.pack(">IIIIIIII", *p) for p in phdrs)
    return bytes(head) + body


@unittest.skipUnless(shutil.which("gcc"), "gcc not installed")
class ElfTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.d = Path(self._tmp.name)
        (self.d / "t.c").write_text(SRC)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _cc(self, name: str, *flags: str) -> Path:
        out = self.d / name
        subprocess.run(["gcc", *flags, "-o", str(out), str(self.d / "t.c")], check=True, capture_output=True)
        return out

    def test_hardened_and_weak_binaries(self) -> None:
        hard = inspect(self._cc("hard", "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2",
                                "-fPIE", "-pie", "-Wl,-z,relro,-z,now"))
        weak = inspect(self._cc("weak", "-O0", "-fno-stack-protector", "-no-pie", "-fno-PIE",
                                "-Wl,-z,norelro", "-z", "execstack"))
        assert hard is not None and weak is not None
        self.assertEqual((hard.kind, hard.pie, hard.nx, hard.relro, hard.canary, hard.fortify),
                         ("executable", True, True, "full", True, True))
        self.assertEqual((weak.pie, weak.nx, weak.relro, weak.canary), (False, False, "none", False))

    def test_only_own_binaries_produce_findings(self) -> None:
        weak = self._cc("weak", "-O0", "-fno-stack-protector", "-no-pie", "-fno-PIE")
        files = [{"image_path": "bin/mine", "host_path": str(weak), "status": "first-party"},
                 {"image_path": "bin/theirs", "host_path": str(weak), "status": "verified"},
                 {"image_path": "etc/conf", "host_path": str(self.d / "t.c"), "status": "first-party"}]
        summary, found = check_binaries(files)
        self.assertEqual([f.id for f in found], ["QSP-H008"])          # QNX copy is summarised only
        self.assertIn("no PIE", found[0].evidence)
        self.assertEqual(summary["summary"]["Your code"]["binaries"], 1)
        self.assertNotIn("QNX", summary["summary"])                     # same file counted once

    def test_listening_programs_are_detected_from_their_code(self) -> None:
        from qsp.elfcheck import listens
        from qsp.surface import LISTENS_ROLE, boot_services
        (self.d / "srv.c").write_text(
            "#include <sys/socket.h>\n#include <netinet/in.h>\n"
            "int main(void){int s=socket(AF_INET,SOCK_STREAM,0);listen(s,1);return accept(s,0,0);}\n")
        srv = self.d / "srv"
        subprocess.run(["gcc", "-o", str(srv), str(self.d / "srv.c")], check=True, capture_output=True)
        self.assertTrue(listens(srv))
        self.assertFalse(listens(self._cc("plain", "-O2")))
        self.assertFalse(listens(self.d / "t.c"))  # not ELF
        svc = {s.name: s for s in boot_services(
            [("post_start.custom", "/system/bin/gatewayd &\n/system/bin/sensord &\nsshd\n")],
            listeners={"gatewayd"})}
        self.assertEqual(svc["gatewayd"].role, LISTENS_ROLE)
        self.assertTrue(svc["gatewayd"].network)
        self.assertFalse(svc["sensord"].network)
        self.assertEqual(svc["sshd"].role, "SSH server")  # known names keep their role


class Elf32BigEndianTests(unittest.TestCase):
    def test_parses_32bit_big_endian(self) -> None:
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "be"
            p.write_bytes(_elf32_be(6))       # GNU_STACK RW-
            info = inspect(p)
            assert info is not None
            self.assertEqual((info.kind, info.pie, info.nx), ("executable", False, True))
            p.write_bytes(_elf32_be(None))    # no GNU_STACK
            info = inspect(p)
            assert info is not None
            self.assertIsNone(info.nx)
            p.write_bytes(b"\x7fELF\x02\x01" + b"\x00" * 10)  # truncated: no crash
            self.assertIsNone(inspect(p))


class VexTests(unittest.TestCase):
    def _vex(self, vulns: list[dict[str, object]]) -> Path:
        p = Path(tempfile.mkdtemp()) / "vex.json"
        p.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "vulnerabilities": vulns}))
        return p

    def test_validation(self) -> None:
        for bad in ([{"id": "CVE-1"}],                                              # no state
                    [{"id": "CVE-1", "analysis": {"state": "not_affected"}}],       # no reason
                    [{"id": "CVE-1", "analysis": {"state": "not_affected", "justification": "trust me"}}]):
            with self.subTest(bad=bad), self.assertRaises(VexError):
                load(self._vex(bad))

    def test_apply_matches_id_and_component(self) -> None:
        stmts = load(self._vex([
            {"id": "CVE-0000-0001", "analysis": {"state": "not_affected",
                                                 "justification": "requires_configuration",
                                                 "detail": "needs musl without PAM"},
             "affects": [{"ref": "openssh"}]},
            {"id": "CVE-0000-0002", "analysis": {"state": "in_triage"}},
            {"id": "CVE-0000-0003", "analysis": {"state": "not_affected", "detail": "x"},
             "affects": [{"ref": "some-other-component"}]},
        ]))
        active, triaged = apply(parse_grype(GRYPE), stmts, SBOM)
        self.assertEqual([f.id for f in triaged], ["CVE-0000-0001"])
        self.assertEqual(triaged[0].vex_detail, "needs musl without PAM")
        by_id = {f.id: f for f in active}
        self.assertEqual(by_id["CVE-0000-0002"].vex_state, "in_triage")  # annotated, still active
        self.assertEqual(by_id["CVE-0000-0003"].vex_state, "")            # different component

    def test_triaged_kev_no_longer_blocks(self) -> None:
        vex = self._vex([{"id": "CVE-0000-0001", "analysis": {"state": "not_affected",
                                                              "detail": "not reachable"}}])
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            for name, doc in (("s.json", SBOM), ("f.json", {"counts": {}}), ("g.json", GRYPE)):
                (root / name).write_text(json.dumps(doc))
            args = ["report", "--sbom", str(root / "s.json"), "--files", str(root / "f.json"),
                    "--grype", str(root / "g.json"), "-o", str(root / "r.html"),
                    "--json", str(root / "r.json"), "--fail-on", "kev", "--vex", str(vex)]
            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(main(args), EXIT_OK)
                self.assertEqual(main(args[:-1] + [str(root / "missing.json")]), EXIT_ERROR)
            doc = json.loads((root / "r.json").read_text())
            self.assertEqual([f["id"] for f in doc["triaged"]], ["CVE-0000-0001"])
            self.assertIn("Triaged out by VEX: 1", (root / "r.html").read_text())



class MachineTest(unittest.TestCase):
    def test_architecture_from_elf_header(self) -> None:
        import struct
        import tempfile

        from qsp.elfcheck import machine
        with tempfile.TemporaryDirectory() as d:
            out = {}
            for name, em in (("x86", 62), ("arm", 183), ("other", 40)):
                p = Path(d) / name
                p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\0" * 9 + struct.pack("<HH", 3, em) + b"\0" * 40)
                out[name] = machine(p)
            (Path(d) / "text").write_text("#!/bin/sh\n")
            out["text"] = machine(Path(d) / "text")
        self.assertEqual(out, {"x86": "x86_64", "arm": "aarch64le", "other": None, "text": None})

if __name__ == "__main__":
    unittest.main()
