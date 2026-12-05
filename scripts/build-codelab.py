#!/usr/bin/env python3
"""Render the codelab Markdown as a standalone web page for GitHub Pages.

    python3 scripts/build-codelab.py        # writes docs/codelab/index.html

The Markdown file stays the single source; rerun this after editing it.
Needs the `markdown` package (requirements-dev.txt).
"""

from __future__ import annotations

import html
import re
import sys
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "docs" / "codelab-boot-test-qnx-ci.md"
OUTPUT = ROOT / "docs" / "codelab" / "index.html"
REPO = "https://github.com/delightverse/qnx-security-pipeline"


def _repo_links(body: str) -> str:
    """Links relative to docs/ point into the repository on GitHub."""
    def fix(m: re.Match[str]) -> str:
        target = m.group(1)
        if target.startswith(("http://", "https://", "#", "mailto:")):
            return m.group(0)
        path = (Path("docs") / target).as_posix()
        parts: list[str] = []
        for part in path.split("/"):
            if part == "..":
                if parts:
                    parts.pop()
            elif part not in ("", "."):
                parts.append(part)
        return f'href="{REPO}/blob/main/{"/".join(parts)}"'
    return re.sub(r'href="([^"]+)"', fix, body)


def build() -> str:
    text = SOURCE.read_text(encoding="utf-8")
    title_m = re.match(r"# (.+)\n", text)
    if not title_m:
        sys.exit(f"{SOURCE}: expected a '# Title' first line")
    title = title_m.group(1).removeprefix("Codelab: ").strip()
    title = title[:1].upper() + title[1:]
    text = text[title_m.end():]
    meta_m = re.match(r"\s*(\*\*Level:\*\*.+)\n", text)
    meta_items: list[tuple[str, str]] = []
    if meta_m:
        for item in meta_m.group(1).split(" · "):
            k = re.match(r"\*\*(.+?):\*\*\s*(.+)", item.strip())
            if k:
                meta_items.append((k.group(1), k.group(2)))
        text = text[meta_m.end():]

    md = markdown.Markdown(extensions=["tables", "fenced_code", "toc"],
                           extension_configs={"toc": {"toc_depth": "2-2"}})
    body = _repo_links(md.convert(text))
    steps = "".join(
        f'<li><a href="#{html.escape(t["id"])}">{html.escape(t["name"])}</a></li>'
        for t in md.toc_tokens)  # type: ignore[attr-defined]
    meta = "".join(f"<div><dt>{html.escape(k)}</dt><dd>{html.escape(v)}</dd></div>"
                   for k, v in meta_items)
    return TEMPLATE.format(title=html.escape(title), meta=meta, steps=steps, body=body,
                           source=f"{REPO}/blob/main/{SOURCE.relative_to(ROOT).as_posix()}",
                           source_name=SOURCE.name)


TEMPLATE = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<meta name="description" content="Codelab: {title}. Run QNX 8.0 tests in QEMU at boot and collect results over the serial console, in GitHub Actions.">
<style>
:root {{ --bg:#fbfaf8; --fg:#1c1b1a; --muted:#5f5b57; --line:#e4e0db; --card:#fff; --code:#f3f1ee;
        --accent:#c8461f; color-scheme:light; }}
@media (prefers-color-scheme: dark) {{
  :root {{ --bg:#141312; --fg:#ecebe9; --muted:#a29d97; --line:#2c2a28; --card:#1c1b19; --code:#201f1d;
          --accent:#e0703f; color-scheme:dark; }} }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--fg);
       font:16px/1.65 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; }}
a {{ color:var(--accent); }}
header {{ border-bottom:1px solid var(--line); }}
.wrap {{ max-width:1120px; margin:0 auto; padding:0 16px; }}
.top {{ padding:14px 0; font-size:.9rem; }}
.top a {{ color:var(--muted); text-decoration:none; }}
.hero {{ padding:28px 0 24px; }}
.hero .kind {{ color:var(--accent); font-weight:600; font-size:.85rem; letter-spacing:.04em; text-transform:uppercase; }}
h1 {{ font-size:2rem; line-height:1.2; margin:6px 0 16px; }}
.meta {{ display:flex; flex-wrap:wrap; gap:8px 28px; margin:0; font-size:.9rem; }}
.meta dt {{ color:var(--muted); }} .meta dd {{ margin:0; font-weight:600; }}
.layout {{ display:grid; grid-template-columns:240px minmax(0,1fr); gap:40px; padding:32px 0 64px; }}
nav.steps {{ position:sticky; top:16px; align-self:start; font-size:.9rem; }}
nav.steps h2 {{ font-size:.8rem; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin:0 0 8px; }}
nav.steps ol {{ list-style:none; padding:0; margin:0; border-left:2px solid var(--line); }}
nav.steps li a {{ display:block; padding:5px 12px; color:var(--fg); text-decoration:none; margin-left:-2px; border-left:2px solid transparent; }}
nav.steps li a:hover {{ border-left-color:var(--accent); color:var(--accent); }}
article {{ max-width:760px; }}
article h2 {{ font-size:1.4rem; margin:44px 0 12px; padding-top:8px; border-top:1px solid var(--line); scroll-margin-top:16px; }}
article h2:first-of-type {{ border-top:0; margin-top:0; }}
pre {{ background:var(--code); border:1px solid var(--line); border-radius:8px; padding:14px 16px; overflow-x:auto;
      font-size:.86rem; line-height:1.5; }}
code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.9em; }}
p code, li code, td code {{ background:var(--code); padding:1px 5px; border-radius:4px; }}
table {{ border-collapse:collapse; width:100%; font-size:.92rem; margin:12px 0 20px; display:block; overflow-x:auto; }}
th, td {{ border:1px solid var(--line); padding:7px 10px; text-align:left; vertical-align:top; }}
th {{ background:var(--card); }}
footer {{ border-top:1px solid var(--line); color:var(--muted); font-size:.85rem; padding:20px 0 40px; }}
@media (max-width: 820px) {{
  .layout {{ grid-template-columns:minmax(0,1fr); gap:16px; }}
  nav.steps {{ position:static; }}
}}
</style>
</head>
<body>
<header>
  <div class="wrap top"><a href="../">qnx-security-pipeline</a> / codelab</div>
  <div class="wrap hero">
    <div class="kind">Codelab</div>
    <h1>{title}</h1>
    <dl class="meta">{meta}</dl>
  </div>
</header>
<div class="wrap layout">
  <nav class="steps" aria-label="Steps"><h2>Steps</h2><ol>{steps}</ol></nav>
  <article>
{body}
  </article>
</div>
<footer><div class="wrap">Source: <a href="{source}">{source_name}</a>. Generated from the Markdown with scripts/build-codelab.py.</div></footer>
</body>
</html>
"""

if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(build(), encoding="utf-8")
    print(f"wrote {OUTPUT.relative_to(ROOT)}")
