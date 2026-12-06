"""What the image starts at boot, from its startup scripts (the attack surface).

Lists every program the startup scripts launch, marking network-facing ones: known
QNX and open-source services by name, and any other program (such as a team's own
daemon) whose binary calls listen() or accept().
Heuristic: commands are read from script lines, ignoring shell built-ins, one-shot
utilities, functions the scripts define, and comments, so the list is a starting point for review, not proof.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

# Program -> role, for programs that accept or make network connections.
NETWORK_ROLES: dict[str, str] = {
    "sshd": "SSH server",
    "qconn": "QNX IDE target agent",
    "pdebug": "remote debug agent",
    "telnetd": "Telnet server",
    "ftpd": "FTP server",
    "tftpd": "TFTP server",
    "inetd": "internet super-server",
    "slinger": "QNX web server",
    "httpd": "web server",
    "lighttpd": "web server",
    "mdnsd": "multicast DNS responder",
    "snmpd": "SNMP agent",
    "ntpd": "NTP daemon",
    "chronyd": "NTP daemon",
    "dhcpcd": "DHCP client",
    "dhclient": "DHCP client",
    "unbound": "DNS resolver",
    "io-sock": "network stack",
    "io-pkt-v6-hc": "network stack",
    "io-pkt-v4-hc": "network stack",
    "rlogind": "rlogin server",
    "rshd": "rsh server",
}

# Not services: shell built-ins, IFS startup-script commands (display_msg,
# procmgr_symlink) and one-shot utilities common in startup scripts.
_NOT_SERVICES = frozenset("""
if then else elif fi for do done while until case esac in function return exit break continue
echo print printf read export unset set shift test true false cd pwd source eval exec trap wait
umask ulimit alias local typeset let [ [[ ] ]] : . ksh sh bash
cp mv rm ln mkdir rmdir chmod chown chgrp touch cat ls sleep waitfor slay kill mount umount
ssh-keygen sed grep awk cut tr head tail date hostname sync on nohup env sort uniq wc find xargs
dd uname ping ifconfig sysctl setconf setfacl getconf reopen chattr df du stty tee basename dirname
display_msg procmgr_symlink if_up
""".split())
# Shell function definitions: "name() {" or "function name".
_FUNC = re.compile(r"^\s*(?:function\s+([\w-]+)|([\w-]+)\s*\(\s*\))", re.MULTILINE)

_WRAPPER = re.compile(r"^(?:START|STARTU|DROPROOT)\([^)]*\)\s*")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=\S*\s*")
_CMD = re.compile(r"^[\w./+-]+$")


@dataclass(frozen=True)
class BootService:
    name: str
    role: str  # network role, or "" for local services
    script: str
    line: int
    command: str

    @property
    def network(self) -> bool:
        return bool(self.role)


def _first_command(line: str) -> str:
    s = line.strip()
    while True:
        m = _WRAPPER.match(s) or _ASSIGN.match(s)
        if not m:
            break
        s = s[m.end():]
    word = s.split(None, 1)[0] if s.split() else ""
    word = word.rstrip(";&|")
    if not word or not _CMD.match(word):
        return ""
    return word.rsplit("/", 1)[-1]


# Role for a program found to accept connections from its own code (see elfcheck.listens).
LISTENS_ROLE = "accepts network connections (from its code)"


def boot_services(scripts: list[tuple[str, str]], helpers: set[str] | None = None,
                  listeners: set[str] | None = None) -> list[BootService]:
    """scripts: (image path or origin, text); helpers: names of shell scripts in the
    image, which are not services; listeners: programs whose binaries call listen()
    or accept(). Returns one entry per program, first occurrence."""
    listeners = listeners or set()
    skip = _NOT_SERVICES | (helpers or set())
    seen: dict[str, BootService] = {}
    functions = {a or b for _, text in scripts for a, b in _FUNC.findall(text)}
    for where, text in scripts:
        for n, raw in enumerate(text.splitlines(), 1):
            line = raw.split(" #", 1)[0].strip()
            if not line or line.startswith("#"):
                continue
            for part in re.split(r"&&|\|\||;", line):
                name = _first_command(part)
                if not name or name in skip or name in functions or name.endswith(".sh"):
                    continue
                if name not in seen:
                    role = NETWORK_ROLES.get(name) or (LISTENS_ROLE if name in listeners else "")
                    seen[name] = BootService(name, role, where, n, part.strip()[:160])
    return sorted(seen.values(), key=lambda s: (not s.network, s.name))
