"""Exploit-mitigation checks on ELF binaries, in pure Python (no readelf needed).

Reads the ELF header, program headers, dynamic section and symbol tables of
32/64-bit, little/big-endian files (QNX x86_64, aarch64le, armle-v7) and reports:

  pie       executable built as position independent (ASLR can move it)
  nx        PT_GNU_STACK present without execute permission (non-executable stack)
  relro     none | partial (PT_GNU_RELRO) | full (plus BIND_NOW)
  canary    references __stack_chk_fail (built with a stack protector)
  fortify   references __*_chk functions (built with _FORTIFY_SOURCE)
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

PT_DYNAMIC, PT_INTERP = 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X = 1
ET_EXEC, ET_DYN = 2, 3
DT_NULL, DT_BIND_NOW, DT_FLAGS, DT_FLAGS_1 = 0, 24, 30, 0x6FFFFFFB
DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x8, 0x1, 0x08000000
SHT_SYMTAB, SHT_DYNSYM = 2, 11
_MAX = 64 * 1024 * 1024


@dataclass(frozen=True)
class ElfInfo:
    kind: str  # executable | shared-library | other
    pie: bool | None  # None for shared libraries (not applicable)
    nx: bool | None  # None: no PT_GNU_STACK, so the stack may be executable
    relro: str  # none | partial | full
    canary: bool
    fortify: bool


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as f:
            return f.read(4) == b"\x7fELF"
    except OSError:
        return False


def inspect(path: Path) -> ElfInfo | None:
    """Return mitigation info, or None if the file is not a readable ELF."""
    try:
        if path.stat().st_size > _MAX:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    try:
        return _inspect(data)
    except (struct.error, IndexError, ValueError):
        return None


def listens(path: Path) -> bool:
    """True if an executable accepts network connections: it uses listen() or
    accept(). Read from its symbol tables, so it works for any program, including
    a team's own daemons whose names no list could know."""
    try:
        if path.stat().st_size > _MAX:
            return False
        d = path.read_bytes()
        if d[:4] != b"\x7fELF" or d[5] not in (1, 2) or d[4] not in (1, 2):
            return False
        is64, end = d[4] == 2, "<" if d[5] == 1 else ">"

        def get(fmt: str, off: int) -> int:
            return int(struct.unpack_from(end + fmt, d, off)[0])

        shoff = get("Q", 0x28) if is64 else get("I", 0x20)
        shentsize, shnum = (get("H", 0x3A), get("H", 0x3C)) if is64 else (get("H", 0x2E), get("H", 0x30))
        names = _symbol_names(d, get, is64, shoff, shentsize, shnum)
    except (OSError, struct.error, IndexError, ValueError):
        return False
    return bool(names & {"listen", "accept", "accept4"})


# e_machine -> QNX architecture name (QNX_TARGET subdirectory).
_MACHINES = {62: "x86_64", 183: "aarch64le"}


def machine(path: Path) -> str | None:
    """QNX architecture of an ELF file, or None if not ELF or not a known machine."""
    try:
        with path.open("rb") as fh:
            head = fh.read(20)
    except OSError:
        return None
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[5] not in (1, 2):
        return None
    return _MACHINES.get(int(struct.unpack_from("<H" if head[5] == 1 else ">H", head, 18)[0]))


def _inspect(d: bytes) -> ElfInfo | None:
    if d[:4] != b"\x7fELF" or d[4] not in (1, 2) or d[5] not in (1, 2):
        return None
    is64 = d[4] == 2
    end = "<" if d[5] == 1 else ">"

    def u(fmt: str, off: int) -> int:
        return int(struct.unpack_from(end + fmt, d, off)[0])

    e_type = u("H", 16)
    if is64:
        phoff, shoff = u("Q", 32), u("Q", 40)
        phentsize, phnum, shentsize, shnum = u("H", 54), u("H", 56), u("H", 58), u("H", 60)
    else:
        phoff, shoff = u("I", 28), u("I", 32)
        phentsize, phnum, shentsize, shnum = u("H", 42), u("H", 44), u("H", 46), u("H", 48)

    has_interp = has_relro = False
    nx: bool | None = None
    dyn_off = dyn_size = 0
    for i in range(phnum):
        o = phoff + i * phentsize
        p_type = u("I", o)
        if is64:
            p_flags, p_offset, p_filesz = u("I", o + 4), u("Q", o + 8), u("Q", o + 32)
        else:
            p_offset, p_filesz, p_flags = u("I", o + 4), u("I", o + 16), u("I", o + 24)
        if p_type == PT_INTERP:
            has_interp = True
        elif p_type == PT_GNU_STACK:
            nx = not (p_flags & PF_X)
        elif p_type == PT_GNU_RELRO:
            has_relro = True
        elif p_type == PT_DYNAMIC:
            dyn_off, dyn_size = p_offset, p_filesz

    bind_now = pie_flag = False
    if dyn_size:
        step = 16 if is64 else 8
        for o in range(dyn_off, dyn_off + dyn_size, step):
            tag = u("q" if is64 else "i", o)
            val = u("Q" if is64 else "I", o + step // 2)
            if tag == DT_NULL:
                break
            if tag == DT_BIND_NOW or (tag == DT_FLAGS and val & DF_BIND_NOW):
                bind_now = True
            if tag == DT_FLAGS_1:
                bind_now = bind_now or bool(val & DF_1_NOW)
                pie_flag = bool(val & DF_1_PIE)

    names = _symbol_names(d, u, is64, shoff, shentsize, shnum)
    canary = "__stack_chk_fail" in names or "__stack_chk_guard" in names
    fortify = any(n.startswith("__") and n.endswith("_chk") and n != "__stack_chk_fail" for n in names)

    if e_type == ET_EXEC or (e_type == ET_DYN and (has_interp or pie_flag)):
        kind = "executable"
        pie: bool | None = e_type == ET_DYN
    elif e_type == ET_DYN:
        kind, pie = "shared-library", None
    else:
        kind, pie = "other", None
    relro = "full" if has_relro and bind_now else "partial" if has_relro else "none"
    return ElfInfo(kind, pie, nx, relro, canary, fortify)


def _symbol_names(d: bytes, get: Callable[[str, int], int], is64: bool, shoff: int,
                  shentsize: int, shnum: int) -> set[str]:
    sections = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if is64:
            sections.append((get("I", o + 4), get("Q", o + 24), get("Q", o + 32), get("I", o + 40)))
        else:
            sections.append((get("I", o + 4), get("I", o + 16), get("I", o + 20), get("I", o + 24)))
    names: set[str] = set()
    sym_size = 24 if is64 else 16
    for sh_type, off, size, link in sections:
        if sh_type not in (SHT_DYNSYM, SHT_SYMTAB) or link >= len(sections):
            continue
        _, str_off, str_size, _ = sections[link]
        strtab = d[str_off:str_off + str_size]
        for o in range(off, off + size, sym_size):
            name_off = get("I", o)
            if 0 < name_off < len(strtab):
                stop = strtab.find(b"\0", name_off)
                names.add(strtab[name_off:stop if stop >= 0 else None].decode("ascii", "replace"))
    return names
