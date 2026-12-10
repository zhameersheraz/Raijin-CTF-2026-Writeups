"""One-off: drop the word solo from the site copy.

The phrasing read as a boast rather than a fact. The facts stay: one player,
61 solves, every challenge worked by that one player.
"""

from pathlib import Path

SITE = Path(__file__).resolve().parent.parent / "site"

REPLACEMENTS = [
    (
        "45 writeups out of 61 solves, every one of them worked solo, from the first request to the last byte of the flag.",
        "45 writeups out of 61 solves, every one of them worked by one player.",
    ),
    (
        '<span class="live">solved solo</span>',
        '<span class="live">one player</span>',
    ),
    (
        "61 solves, 11000 points,\n         every challenge worked solo.",
        "61 solves, 11000 points,\n         every challenge worked by one player.",
    ),
    (
        '<p class="solo">Solved solo by zshrc, Zeraxis.</p>',
        '<p class="byline">Solved by zshrc, Zeraxis.</p>',
    ),
]

CSS = [
    (".hero .solo{", ".hero .byline{"),
    (".page-head .solo{", ".page-head .byline{"),
]

changed = 0
for path in sorted(SITE.rglob("*.html")):
    text = path.read_text(encoding="utf-8")
    original = text
    for old, new in REPLACEMENTS:
        text = text.replace(old, new)
    if text != original:
        path.write_text(text, encoding="utf-8")
        changed += 1

css_path = SITE / "theme.css"
css = css_path.read_text(encoding="utf-8")
for old, new in CSS:
    css = css.replace(old, new)
css_path.write_text(css, encoding="utf-8")

print(f"{changed} pages reworded")
left = sum(1 for p in SITE.rglob("*.html") if "solo" in p.read_text(encoding="utf-8").lower())
print(f"pages still mentioning solo: {left}")
print("css mentions solo:", "solo" in css.lower())
