"""Parse QNX buildfiles (mkifs / mkqnx6fs style) into a list of image entries.

Grammar handled (a defensive subset; anything unrecognised is kept as
kind="unparsed" so it shows up in the report instead of being dropped):

    # comment
    [attr attr=val]                      attribute-only line (sets defaults)
    [attrs] target/path=host/path        file taken from the host
    [attrs] target/path                  host path equals target path
    [attrs] target/path={ ... }          inline file content (may span lines)
    [type=link] target/path=link-target  symbolic link
    [type=hlink] target/path=other-file  hard link to another image file
    [type=dir] target/path               directory
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

_ATTR_RE = re.compile(r"^\[([^\]]*)\]\s*")


@dataclass(frozen=True)
class Entry:
    buildfile: str
    line: int
    kind: str  # "file" | "inline" | "link" | "dir" | "unparsed" (hlink counts as link)
    target: str  # path inside the image
    source: str = ""  # host path as written (file) or link target (link)
    attrs: dict[str, str] = field(default_factory=dict)
    raw: str = ""  # the line as written, for reporting
    content: str = ""  # text of an inline file


def _parse_attrs(text: str) -> dict[str, str]:
    attrs: dict[str, str] = {}
    for token in text.split():
        key, sep, val = token.partition("=")
        attrs[key.lstrip("+-")] = val if sep else ("false" if key.startswith("-") else "true")
    return attrs


def _strip_comment(line: str) -> str:
    # A '#' starts a comment only at the beginning of a token.
    out = []
    prev = " "
    for ch in line:
        if ch == "#" and prev.isspace():
            break
        out.append(ch)
        prev = ch
    return "".join(out).strip()


def parse_text(text: str, name: str) -> list[Entry]:
    entries: list[Entry] = []
    defaults: dict[str, str] = {}  # attributes alone on a line apply to all later lines
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        lineno = i + 1
        raw = lines[i]
        i += 1
        line = _strip_comment(raw)
        if not line:
            continue

        stripped = line
        own: dict[str, str] = {}
        while (m := _ATTR_RE.match(line)) is not None:
            own.update(_parse_attrs(m.group(1)))
            line = line[m.end():]
        if not line:
            defaults.update(own)  # attribute-only line sets new defaults
            continue
        attrs = {**defaults, **own}

        target, sep, value = line.partition("=")
        target = target.strip().strip('"')
        value = value.strip()

        if sep and value.startswith("{"):
            # Inline content: consume until the closing brace, keeping the text.
            # The opening line is comment-stripped already, so take its raw form.
            opening = raw[raw.index("{") + 1:] if "{" in raw else ""
            body = [opening]
            depth = value.count("{") - value.count("}")
            while depth > 0 and i < len(lines):
                body.append(lines[i])
                depth += lines[i].count("{") - lines[i].count("}")
                i += 1
            text = "\n".join(body)
            close = text.rfind("}")
            content = (text[:close] if close >= 0 else text).strip("\n")
            entries.append(Entry(name, lineno, "inline", target, "", attrs, content=content))
            continue

        ftype = attrs.get("type", "file")
        if ftype == "dir":
            entries.append(Entry(name, lineno, "dir", target, "", attrs))
        elif ftype in ("link", "hlink"):
            entries.append(Entry(name, lineno, "link", target, value.strip('"'), attrs))
        elif ftype == "file":
            source = value.strip('"') if sep else target
            if not target or " " in target:
                entries.append(Entry(name, lineno, "unparsed", line, "", attrs, stripped))
            else:
                entries.append(Entry(name, lineno, "file", target, source, attrs))
        else:
            entries.append(Entry(name, lineno, "unparsed", line, "", attrs, stripped))
    return entries


def parse_file(path: Path) -> list[Entry]:
    return parse_text(path.read_text(encoding="utf-8", errors="replace"), path.name)


def parse_build_dir(build_dir: Path) -> list[Entry]:
    entries: list[Entry] = []
    for bf in sorted(build_dir.glob("*.build")):
        entries.extend(parse_file(bf))
    return entries


_VIRTUAL = re.compile(r"\[[^\]]*?\bvirtual=([A-Za-z0-9_]+)")


def declared_arch(build_dir: Path) -> str | None:
    """Target architecture from the boot image's [virtual=ARCH,...] attribute."""
    for bf in sorted(build_dir.glob("*.build")):
        try:
            m = _VIRTUAL.search(bf.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if m:
            return m.group(1)
    return None
