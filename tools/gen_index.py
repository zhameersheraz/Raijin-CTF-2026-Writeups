"""Rebuild the write-up catalogue.

    python tools/gen_index.py

It rewrites the catalogue in README.md and writes the same catalogue to
docs/index.md as a standalone page with links that work from the docs
folder.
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
            # A folder with a space in its name has to have the link target
            # wrapped in angle brackets. Without them GitHub takes the whole
            # thing as literal text and the link does not exist.
            path = f"{prefix}{name}/{slug}.md"
            if " " in path:
                path = f"<{path}>"
            lines.append(f"- [{title}]({path}) · {points} points")
        lines.append("")

    total = sum(len(items) for _, items in rows)
    lines.append(f"<!-- {total} write-ups in {len(rows)} categories -->")
    return "\n".join(lines), total, len(rows)


def splice(readme: str, body: str) -> str:
    """Replace everything between the first category heading and the next top
    level heading, so the catalogue can be rebuilt at any time."""
    start = readme.find("\n#### ")
    if start == -1:
        start = readme.find("#### ")
        if start == -1:
            raise SystemExit("the README has no catalogue section to replace")
    end = readme.find("\n## ", start + 1)
    if end == -1:
        raise SystemExit("the README has no heading after the catalogue")
    return readme[: start + 1] + body + "\n\n" + readme[end + 1:]


if __name__ == "__main__":
    body, total, categories = catalogue("writeups/")
    readme = README.read_text(encoding="utf-8")
    README.write_text(splice(readme, body), encoding="utf-8")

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
