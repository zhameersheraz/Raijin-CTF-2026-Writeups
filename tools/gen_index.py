"""Rebuild the write-up catalogue.

    python tools/gen_index.py

It replaces the <!-- INDEX --> marker in README.md with the write-ups grouped
by category, and writes the same catalogue to docs/index.md as a standalone
page with links that work from the docs folder.
"""

import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent
WRITEUPS = ROOT / "writeups"
README = ROOT / "README.md"
STANDALONE = ROOT / "docs" / "index.md"


def catalogue(prefix: str) -> tuple[str, int, int]:
    rows = []
    for folder in sorted(WRITEUPS.iterdir()):
        if not folder.is_dir():
            continue
        items = []
        for f in sorted(folder.glob("*.md")):
            text = f.read_text(encoding="utf-8")
            title = re.search(r'^title: "(.*)"', text, re.M)
            points = re.search(r'^points: "(.*)"', text, re.M)
            items.append((title.group(1) if title else f.stem,
                          points.group(1) if points else "",
                          f.stem))
        rows.append((folder.name, items))

    lines = []
    for name, items in rows:
        lines.append(f"#### {name} ({len(items)})")
        lines.append("")
        for title, points, slug in items:
            lines.append(f"- [{title}]({prefix}{name}/{slug}.md) · {points} points")
        lines.append("")

    total = sum(len(items) for _, items in rows)
    lines.append(f"<!-- {total} write-ups in {len(rows)} categories -->")
    return "\n".join(lines), total, len(rows)


body, total, categories = catalogue("writeups/")
readme = README.read_text(encoding="utf-8")
if "<!-- INDEX -->" in readme:
    README.write_text(readme.replace("<!-- INDEX -->", body), encoding="utf-8")
else:
    print("the README index is already in place")

STANDALONE.parent.mkdir(exist_ok=True)
standalone, _, _ = catalogue("../writeups/")
STANDALONE.write_text(
    "# RAIJIN CTF 2026 write-up catalogue\n\n"
    "Forty-five write-ups in eleven categories. "
    "The [full repository](https://github.com/zhameersheraz/Raijin-CTF-2026-Writeups) "
    "has them all, and the [live site](https://raijin-ctf-2026-writeups.pages.dev/) "
    "publishes the same pages.\n\n" + standalone + "\n",
    encoding="utf-8",
)

print(f"index written: {total} write-ups in {categories} categories")
