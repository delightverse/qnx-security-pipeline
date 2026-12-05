"""Image hardening checks, read from the build output (nothing is executed).

Each check looks for a configuration that is common in development images and
risky in a shipped product: debug agents started at boot, permissive SSH
settings, accounts without passwords, setuid and world-writable files.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .buildfile import Entry
from .elfcheck import ElfInfo, inspect, is_elf

SEVERITY_RANK = {"high": 3, "medium": 2, "low": 1}
_MAX_TEXT = 1024 * 1024


@dataclass(frozen=True)
class HardeningFinding:
    id: str
    severity: str  # high | medium | low
    title: str
    location: str  # where in the image, and where it came from
    evidence: str
    fix: str


# ------------------------------------------------------------------ sources


@dataclass(frozen=True)
class _Text:
    image_path: str
    origin: str  # buildfile:line, or the generated file
    text: str


def collect_texts(entries: Iterable[Entry], files: Iterable[dict[str, str]]) -> list[_Text]:
    """Inline files from the buildfiles plus generated files (scripts, configs)."""
    out = [_Text(e.target, f"{e.buildfile}:{e.line}", e.content)
           for e in entries if e.kind == "inline" and e.content]
    for f in files:
        if f.get("status") not in ("generated", "first-party"):
            continue
        p = Path(f["host_path"])
        try:
            if not p.is_file() or p.stat().st_size > _MAX_TEXT:
                continue
            data = p.read_bytes()
        except OSError:
            continue
        if b"\x00" in data[:4096]:  # binary
            continue
        out.append(_Text(f["image_path"], p.name, data.decode("utf-8", "replace")))
    return out


# ------------------------------------------------------------------ debug services

_SERVICES = {
    "qconn": ("high", "QNX IDE target agent (qconn) starts at boot",
              "qconn accepts network connections from the QNX IDE to launch, debug and profile "
              "processes and transfer files, with no authentication."),
    "pdebug": ("high", "Remote debug agent (pdebug) starts at boot",
               "pdebug lets a remote debugger attach to and control processes."),
    "telnetd": ("high", "Telnet server starts at boot",
                "Telnet sends credentials and sessions unencrypted."),
    "ftpd": ("medium", "FTP server starts at boot", "FTP sends credentials unencrypted."),
    "inetd": ("medium", "inetd starts at boot",
              "inetd can start further network services; review its configuration."),
}
_SERVICE_RE = re.compile(
    r"(?:^|[\s;&|(])(?:[\w./-]*/)?(" + "|".join(_SERVICES) + r")(?=$|[\s&;|)])"
)


def _strip_comment(line: str) -> str:
    out, prev = [], " "
    for ch in line:
        if ch == "#" and prev.isspace():
            break
        out.append(ch)
        prev = ch
    return "".join(out).strip()


def check_services(texts: list[_Text]) -> list[HardeningFinding]:
    found = []
    for t in texts:
        for n, raw in enumerate(t.text.splitlines(), 1):
            line = _strip_comment(raw)
            if not line or line.startswith(("echo ", "print ", "printf ")):
                continue
            m = _SERVICE_RE.search(line)
            if m:
                sev, title, why = _SERVICES[m.group(1)]
                origin = "" if t.origin == t.image_path.rsplit("/", 1)[-1] else f", from {t.origin}"
                found.append(HardeningFinding(
                    "QSP-H001", sev, title, f"{t.image_path} (line {n}{origin})",
                    f"Started by \u201c{line}\u201d. {why}",
                    f"Remove {m.group(1)} from the production image's startup."))
    return found


# ------------------------------------------------------------------ sshd


def _sshd_settings(text: str) -> dict[str, str]:
    """Global settings; OpenSSH uses the first value given for each keyword."""
    settings: dict[str, str] = {}
    for raw in text.splitlines():
        line = _strip_comment(raw)
        if not line:
            continue
        parts = line.split(None, 1)
        key = parts[0].lower()
        if key == "match":
            break
        if len(parts) == 2:
            settings.setdefault(key, parts[1].strip().lower())
    return settings


def check_sshd(texts: list[_Text]) -> list[HardeningFinding]:
    found = []
    for t in texts:
        if not t.image_path.endswith("sshd_config"):
            continue
        s = _sshd_settings(t.text)
        where = f"{t.image_path} (from {t.origin})"
        if s.get("permitrootlogin") == "yes":
            found.append(HardeningFinding(
                "QSP-H002", "high", "SSH allows root login", where, "PermitRootLogin yes",
                "Set PermitRootLogin no, or prohibit-password if root access by key is required."))
        if s.get("permitemptypasswords") == "yes":
            found.append(HardeningFinding(
                "QSP-H004", "high", "SSH accepts empty passwords", where, "PermitEmptyPasswords yes",
                "Set PermitEmptyPasswords no."))
        # OpenSSH defaults: PasswordAuthentication yes, KbdInteractiveAuthentication yes, UsePAM no.
        password = s.get("passwordauthentication", "yes") == "yes"
        kbd_pam = (s.get("usepam") == "yes"
                   and s.get("kbdinteractiveauthentication",
                             s.get("challengeresponseauthentication", "yes")) == "yes")
        if password or kbd_pam:
            if password:
                evidence = "PasswordAuthentication " + ("yes" if "passwordauthentication" in s
                                                         else "not set (OpenSSH default: yes)")
            else:
                evidence = ("PasswordAuthentication no, but UsePAM yes with keyboard-interactive "
                            "authentication enabled: PAM still accepts passwords")
            found.append(HardeningFinding(
                "QSP-H003", "medium", "SSH accepts passwords", where, evidence,
                "Set PasswordAuthentication no and KbdInteractiveAuthentication no; use keys."))
    return found


# ------------------------------------------------------------------ accounts


def check_accounts(texts: list[_Text]) -> list[HardeningFinding]:
    found = []
    for t in texts:
        name = t.image_path.rsplit("/", 1)[-1]
        if name not in ("shadow", "passwd"):
            continue
        for line in t.text.splitlines():
            fields = line.split(":")
            if len(fields) < 2 or not fields[0] or line.startswith("#"):
                continue
            if fields[1] == "":
                found.append(HardeningFinding(
                    "QSP-H005", "high", f"Account '{fields[0]}' has no password",
                    f"{t.image_path} (from {t.origin})", f"{fields[0]}: empty password field",
                    "Set a password hash, or lock the account with '*' if it must not log in."))
    return found


# ------------------------------------------------------------------ QNX security policy


def check_secpol(entries: Iterable[Entry], texts: list[_Text]) -> list[HardeningFinding]:
    """QNX security policies (secpol) confine each process to the abilities it needs.
    An image uses them if it ships a compiled policy or its startup loads one."""
    ships_policy = any("secpol" in e.target.rsplit("/", 1)[-1] for e in entries if e.kind == "file")
    loads_policy = any(re.search(r"\bsecpol(push|launch)\b", t.text) for t in texts)
    if ships_policy or loads_policy:
        return []
    return [HardeningFinding(
        "QSP-H009", "low", "No QNX security policy", "image",
        "No compiled security policy (secpol.bin) in the image and no secpolpush at startup, so processes "
        "run with traditional root/non-root privileges only.",
        "Build the image with a QNX security policy so each process gets only the abilities it needs "
        "(see the mkqnximage options and QNX's security policy documentation).")]


# ------------------------------------------------------------------ permissions

_OCTAL = re.compile(r"^[0-7]{3,4}$")


def _mode_bits(value: str) -> tuple[bool, bool, bool, bool]:
    """(setuid or setgid, world-writable, sticky, understood) for a perms attribute."""
    v = value.strip()
    if _OCTAL.match(v):
        m = int(v, 8)
        return bool(m & 0o6000), bool(m & 0o002), bool(m & 0o1000), True
    sym = v.lower()
    return ("+s" in sym, any(x in sym for x in ("o+w", "a+w")) or sym.startswith("+w"),
            "+t" in sym, False)


# Binaries that are setuid by convention: they need privilege to do their job
# (write the password database, open raw sockets, switch user).
EXPECTED_SETUID = frozenset({
    "login", "passwd", "su", "newgrp", "chsh", "chfn", "sudo",
    "ping", "ping6", "traceroute", "traceroute6",
})


def check_permissions(entries: Iterable[Entry]) -> list[HardeningFinding]:
    found = []
    expected: list[str] = []
    for e in entries:
        if e.kind not in ("file", "dir"):
            continue
        value = e.attrs.get("dperms" if e.kind == "dir" and "dperms" in e.attrs else "perms", "")
        if not value or value in ("*", "true"):
            continue
        special, world_w, sticky, _ = _mode_bits(value)
        where = f"/{e.target.lstrip('/')} ({e.buildfile}:{e.line})"
        if special and e.kind == "file":
            name = e.target.rstrip("/").rsplit("/", 1)[-1]
            if name in EXPECTED_SETUID:
                expected.append(f"/{e.target.lstrip('/')}")
            else:
                found.append(HardeningFinding(
                    "QSP-H006", "medium", f"Unexpected setuid or setgid file: {name}", where,
                    f"perms={value}; not a binary that is conventionally setuid",
                    "Remove the setuid/setgid bit unless this binary needs it, and document why."))
        if world_w and not (e.kind == "dir" and sticky):
            found.append(HardeningFinding(
                "QSP-H007", "medium", f"World-writable {'directory' if e.kind == 'dir' else 'file'}",
                where, f"{'dperms' if e.kind == 'dir' else 'perms'}={value}",
                "Remove world write access" + (", or set the sticky bit" if e.kind == "dir" else "") + "."))
    if expected:
        names = ", ".join(sorted(p.rsplit("/", 1)[-1] for p in expected))
        found.append(HardeningFinding(
            "QSP-H006", "low", f"{len(expected)} standard setuid binaries",
            ", ".join(sorted(expected)), f"Conventionally setuid: {names}",
            "Confirm each is needed on the device; remove those it does not use (ping, traceroute "
            "are often unnecessary in production)."))
    return found


_MITIGATIONS = ("pie", "nx", "relro", "canary", "fortify")


def _gaps(info: ElfInfo) -> list[str]:
    gaps = []
    if info.kind == "executable" and info.pie is False:
        gaps.append("not position independent (no PIE): defeats ASLR")
    if info.nx is not True:
        gaps.append("executable stack" if info.nx is False else "no PT_GNU_STACK (stack may be executable)")
    if info.relro != "full":
        gaps.append(f"RELRO {info.relro} (want full: -Wl,-z,relro,-z,now)")
    if not info.canary:
        gaps.append("no stack protector (-fstack-protector-strong)")
    return gaps


def check_binaries(files: list[dict[str, str]]) -> tuple[dict[str, Any], list[HardeningFinding]]:
    """Mitigations for every ELF in the image. Only the team's own binaries produce
    findings (they can rebuild them); QNX's are summarised."""
    summary: dict[str, dict[str, int]] = {}
    rows: list[dict[str, Any]] = []
    found: list[HardeningFinding] = []
    seen: set[str] = set()
    for f in files:
        status = f.get("status")
        if status not in ("verified", "mismatch", "first-party"):
            continue
        host = Path(f["host_path"])
        key = str(host.resolve())
        if key in seen or not is_elf(host):
            continue
        seen.add(key)
        info = inspect(host)
        if info is None or info.kind == "other":
            continue
        origin = "Your code" if status == "first-party" else "QNX"
        s = summary.setdefault(origin, {"binaries": 0, **{m: 0 for m in _MITIGATIONS}})
        s["binaries"] += 1
        s["pie"] += int(info.pie is not False)  # libraries count as position independent
        s["nx"] += int(info.nx is True)
        s["relro"] += int(info.relro == "full")
        s["canary"] += int(info.canary)
        s["fortify"] += int(info.fortify)
        rows.append({"image_path": f["image_path"], "origin": origin, "kind": info.kind,
                     "pie": info.pie, "nx": info.nx, "relro": info.relro,
                     "canary": info.canary, "fortify": info.fortify})
        gaps = _gaps(info)
        if origin == "Your code" and gaps:
            found.append(HardeningFinding(
                "QSP-H008", "medium", f"Missing exploit mitigations: {f['image_path'].rsplit('/', 1)[-1]}",
                f"/{f['image_path'].lstrip('/')}", "; ".join(gaps),
                "Build with -fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie "
                "-Wl,-z,relro,-z,now (and keep the stack non-executable)."))
    rows.sort(key=lambda r: (r["origin"] != "Your code", r["image_path"]))
    return {"summary": summary, "files": rows}, found


def run_checks(entries: list[Entry], files: list[dict[str, str]]) -> list[HardeningFinding]:
    texts = collect_texts(entries, files)
    found = (check_services(texts) + check_sshd(texts) + check_accounts(texts)
             + check_permissions(entries) + check_secpol(entries, texts))
    return sorted(found, key=lambda f: (-SEVERITY_RANK[f.severity], f.id, f.location))
