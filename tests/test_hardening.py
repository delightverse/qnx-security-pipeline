from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from qsp.buildfile import parse_text
from qsp.hardening import HardeningFinding, check_permissions, check_secpol, collect_texts, run_checks
from qsp.secrets import scan_texts
from qsp.surface import boot_services

# The sshd_config mkqnximage generated for the real image (abridged).
SYSTEM_BUILD = """\
[perms=444] etc/ssh/sshd_config={
HostKey /data/var/ssh/ssh_host_rsa_key
# Disallow sshd's password checking though passwords might still be allowed
PasswordAuthentication no
PermitRootLogin yes
UsePAM yes
SshdSessionPath /system/bin/sshd-session
}
[perms=755] bin/ok=usr/bin/ok
[perms=4755] bin/su=usr/bin/su
[perms=4755] bin/ping=usr/bin/ping
[perms=4711] bin/evil=usr/bin/evil
[perms=0666] etc/notes=notes
[type=dir dperms=1777] tmp
[type=dir dperms=0777] var/drop
"""

STARTUP = """\
echo "---> Starting sshd"
 /system/bin/sshd -f /system/etc/ssh/sshd_config

 qconn
# pdebug 8000 &
echo "qconn is only mentioned here"
"""


def _ssh(found: list[HardeningFinding]) -> list[HardeningFinding]:
    return [f for f in found if f.id in ("QSP-H002", "QSP-H003", "QSP-H004")]


class HardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        d = Path(self._tmp.name)
        (d / "startup.sh").write_text(STARTUP)
        (d / "shadow").write_text("root:$hash:0:0\nqnxuser::0:0\nlocked:*:0:0\n")
        (d / "blob").write_bytes(b"\x00\x01qconn\x00")
        self.files = [
            {"image_path": "startup.sh", "host_path": str(d / "startup.sh"), "status": "generated"},
            {"image_path": "var/etc/shadow", "host_path": str(d / "shadow"), "status": "generated"},
            {"image_path": "bin/blob", "host_path": str(d / "blob"), "status": "first-party"},
        ]
        self.entries = parse_text(SYSTEM_BUILD, "system.build")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_real_image_configuration(self) -> None:
        found = run_checks(self.entries, self.files)
        ids = sorted(f.id for f in found)
        self.assertEqual(ids, ["QSP-H001", "QSP-H002", "QSP-H003", "QSP-H005",
                               "QSP-H006", "QSP-H006", "QSP-H007", "QSP-H007", "QSP-H009"])
        setuid = sorted((f.severity, f.title) for f in found if f.id == "QSP-H006")
        self.assertEqual(setuid, [("low", "2 standard setuid binaries"),
                                  ("medium", "Unexpected setuid or setgid file: evil")])
        by_id = {f.id: f for f in found}
        self.assertIn("qconn", by_id["QSP-H001"].evidence)           # active line, not echo/comment
        self.assertIn("line 4", by_id["QSP-H001"].location)
        self.assertIn("UsePAM yes", by_id["QSP-H003"].evidence)       # PAM keyboard-interactive
        self.assertIn("qnxuser", by_id["QSP-H005"].title)
        self.assertEqual(found[0].severity, "high")                   # sorted by severity

    def test_safe_sshd_has_no_ssh_findings(self) -> None:
        safe = parse_text("etc/ssh/sshd_config={\nPermitRootLogin no\nPasswordAuthentication no\n"
                          "KbdInteractiveAuthentication no\nUsePAM yes\n}\n", "s.build")
        self.assertEqual(_ssh(run_checks(safe, [])), [])

    def test_first_value_wins_and_match_blocks_ignored(self) -> None:
        cfg = parse_text("etc/ssh/sshd_config={\nPermitRootLogin no\nPermitRootLogin yes\n"
                         "PasswordAuthentication no\nKbdInteractiveAuthentication no\n"
                         "Match User admin\n  PermitRootLogin yes\n}\n", "s.build")
        self.assertEqual(_ssh(run_checks(cfg, [])), [])

    def test_secpol_detected_when_policy_shipped_or_loaded(self) -> None:
        shipped = parse_text("proc/boot/secpol.bin=build/secpol.bin\n", "ifs.build")
        self.assertEqual(check_secpol(shipped, []), [])
        loaded = parse_text("etc/rc={\nsecpolpush\n}\n", "ifs.build")
        self.assertEqual(check_secpol(loaded, collect_texts(loaded, [])), [])
        self.assertEqual([f.id for f in check_secpol([], [])], ["QSP-H009"])

    def test_boot_services_from_real_startup_lines(self) -> None:
        script = (" io-sock -m phy -m pci -d vtnet_pci\nstart_net.sh\n"
                  "if [ ! -f /data/var/ssh/ssh_host_rsa_key ]; then\n"
                  "    ssh-keygen -q -t rsa -N '' -f /data/var/ssh/ssh_host_rsa_key\nfi\n"
                  " /system/bin/sshd -f /system/etc/ssh/sshd_config\n qconn\n"
                  "START(mqueue_t) mqueue DROPROOT(mqueue_uid)\nFOO=1 random -t &\n# telnetd\n"
                  "display_msg() {\n  echo \"$1\"\n}\ndisplay_msg hi\nuname -a\nifconfig vtnet0 up\n")
        svc = {s.name: s for s in boot_services([("startup.sh", script)])}
        self.assertEqual(sorted(svc), ["io-sock", "mqueue", "qconn", "random", "sshd"])
        self.assertTrue(svc["sshd"].network and svc["qconn"].network and svc["io-sock"].network)
        self.assertFalse(svc["mqueue"].network)
        self.assertEqual(svc["sshd"].line, 6)
        helper = boot_services([("startup.sh", "if_up vtnet0\nsshd\n")], {"if_up"})
        self.assertEqual([s.name for s in helper], ["sshd"])

    def test_secrets_are_redacted(self) -> None:
        found = scan_texts([("etc/app.conf", "db_password=hunter2hunter2\nkey=AKIAIOSFODNN7EXAMPLE\n")])
        self.assertEqual([f.kind for f in found],
                         ["AWS access key ID", "Credential in configuration (password)"])
        leaked = [f for f in found if "hunter2hunter2" in f.evidence or "IOSFODNN7" in f.evidence]
        self.assertEqual(leaked, [])
        buildfile = "/etc/passwd=output/build/passwd\n/bin/pwd=toybox\n/data/shadow.bak=x/y/zz\n"
        self.assertEqual(scan_texts([("build/system.build", buildfile)]), [])

    def test_sticky_world_writable_dir_is_fine(self) -> None:
        found = check_permissions(parse_text("[type=dir dperms=1777] tmp\n", "b"))
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
