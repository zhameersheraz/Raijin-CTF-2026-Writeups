"""Check that the site copy does not drift back into boasting.

The phrasing that described the run as something done alone was read as a
brag rather than a fact, so it was taken out. This keeps it out.

    python tools/check_copy.py
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SITE = ROOT / "site"

# The word, and the way it was used. A factual mention of a one player entry
# is fine in these places.
ALLOWED = [
    (re.compile(r"one player", re.I), "one player"),
]

hits = []
for path in sorted(SITE.rglob("*.html")):
    text = path.read_text(encoding="utf-8")
    for number, line in enumerate(text.splitlines(), 1):
        if "solo" not in line.lower():
            continue
        if any(pattern.search(line) for pattern, _ in ALLOWED):
            continue
        hits.append(f"{path.relative_to(ROOT)}:{number}: {line.strip()[:120]}")

for hit in hits:
    print(hit)

if hits:
    print(f"\n{len(hits)} places still boast about it")
    sys.exit(1)

print("the copy is clean")
