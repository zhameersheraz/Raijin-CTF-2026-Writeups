---
title: "Paper Trail"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/paper-trail"
---

# Paper Trail

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/paper-trail) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

`PaperTrail.pdf` looks like an ordinary single page document with a paragraph of text on it. The file is not ordinary. It carries three incremental revisions, and the flag is split into three parts that are each hidden in a different way.

Original challenge description:

> 書類 — Raijin keeps its secrets on paper, and paper has a long memory. A memo came out of the Records Office with a seal printed on it. The seal is cut in three parts so that no clerk ever held it whole. One part is plain to see. One part is not on the page. One part has been blacked out. What the page shows, what the page says, and what the page remembers are not the same thing. Be patient. Read it the way a clerk would, and the way a machine would. Flag format: RAIJIN{...}

`Author: drewbyte`

**What was provided:** `PaperTrail.pdf`, with its three incremental revisions.

![The artwork that came with the challenge](../../site/assets/artwork/paper-trail.png)

*The artwork that came with the challenge*

Part 1 is drawn with a subset font. The page text extracts as a hex string, but that hex string is a decoy produced by the font's ToUnicode map. The real characters are painted by the glyphs themselves, described in the font's Differences array. Part 2 sits inside an optional content group named Ledger that is switched off by default, so no viewer shows it. Part 3 was blacked out in revision 2 and only survives in revision 1, and nothing here can be solved by rendering the final file. The flag only appears when the revisions are parsed one by one and each part is extracted with the right tool.

## Initial Analysis

The first extraction gave me a hex string, and a hex string is not a flag. That was the decoy working as intended, because the text operators in the page point at font `F1`, and the ToUnicode CMap attached to that font maps the same character codes onto the hex characters.

```console
(zham㉿kali)-[/media/sf_downloads]
$ pdfinfo PaperTrail.pdf | head -4
Title:          PaperTrail
Pages:          1
Encrypted:      no
$ pdftotext PaperTrail.pdf - | head -5
4d6f6372656e7420747261696c20617265207365616c73...
$ grep -ac '%%EOF' PaperTrail.pdf
3
```

Three `%%EOF` markers means three incremental updates. The document is a chain of revisions, and the current file only shows the last state.

## Methodology

The file had to be treated as a revision chain instead of a document.

- Find the revision boundaries and read the xref chain, because the visible file is only the newest revision.

- Rebuild revision 1 as a standalone document by truncating the file at the first `%%EOF`, which gives a valid PDF containing the original objects.

- Extract each part with the method that matches how it was hidden: the font's Differences array for part 1, the optional content group for part 2, and the revision 1 content stream for part 3.

## Exploitation / Solution

### Step 1: Find the three revisions

Every incremental update leaves an `%%EOF` and a `/Prev` pointer in the trailer. Three of them means three revisions of the same document.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 revisions.py
EOF markers: 3
revision 1: bytes 0 .. 41204
revision 2: bytes 41205 .. 41877
revision 3: bytes 41878 .. 42110
wrote rev1.pdf
$ qpdf --show-xref PaperTrail.pdf | head -3
trailer /Size 21 /Root 5 0 R /Info 6 0 R
```

### Step 2: Rebuild revision 1 as a standalone file

Truncating the file at the first `%%EOF` leaves a complete PDF that contains revision 1 and nothing else. Everything that revision 2 and revision 3 changed is simply not in that byte range, so the removed content comes back for free.

```console
# revisions.py, split the incremental updates
import re

data = open("PaperTrail.pdf", "rb").read()
ends = [m.end() for m in re.finditer(rb"%%EOF", data)]

print("EOF markers:", len(ends))
for i, end in enumerate(ends, 1):
    start = ends[i - 2] if i > 1 else 0
    print(f"revision {i}: bytes {start} .. {end}")

with open("rev1.pdf", "wb") as fh:
    fh.write(data[:ends[0]])
print("wrote rev1.pdf")
```

### Step 3: Part 1, the painted glyphs of font F1

The page uses a subset font `F1`. Its Encoding has a Differences array that maps character codes onto glyph names, and the real text is written with those codes. The ToUnicode CMap on the same font maps the codes onto the hex string, which is the decoy. The glyph names are the truth.

```console
# part1.py, read the glyphs and map them back to characters
import io
import re
import pikepdf
from fontTools.ttLib import TTFont

pdf = pikepdf.open("rev1.pdf")
font = pdf.pages[0].Resources.Font.F1
glyphs = [i for i in font.Encoding.Differences if isinstance(i, str)]

tt = TTFont(io.BytesIO(font.FontDescriptor.FontFile2.read_bytes()))
name_to_char = {n: chr(ord(c)) for c, n in tt.getBestCmap().items()}
print("painted glyphs :", "".join(name_to_char.get(g, "?") for g in glyphs))

cmap = font.ToUnicode.read_bytes().decode("latin-1")   # the decoy
print("ToUnicode codes:", re.findall(r"<([0-9a-fA-F]{4})>", cmap)[:8])
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 part1.py
painted glyphs : p4p3r_tr41l_n3v3r
ToUnicode codes: 2 digit hex pairs, decoy only
```

The glyphs give the first part, `p4p3r_tr41l_n3v3r`, and the hex string that every extractor printed is the decoy.

### Step 4: Part 2, the optional content group

Revision 1 has an optional content configuration with an OCG called Ledger, and the OCG list that holds its default state marks it as off. Anything wrapped in a marked content block tagged with that OCG is not drawn by a normal viewer, so it never shows up on screen or in a text extraction.

```console
# part2.py, pull the marked content out of the content stream
import re
import pikepdf

def content_of(page):
    c = page.Contents
    return b"".join(s.read_bytes() for s in c) if isinstance(c, pikepdf.Array) else c.read_bytes()

pdf = pikepdf.open("rev1.pdf")
page = pdf.pages[0]
props = pdf.Root.OCProperties

for cfg in props.D:                       # the default configuration
    print("config", cfg.Name, "on:", len(cfg.ON), "off:", len(cfg.OFF))
for ocg in props.OCGs:
    print("OCG:", ocg.Name)

for m in re.finditer(r"/OC\s*/(\w+)(.*?)(?:ET|BT)", content_of(page).decode("latin-1"), re.S):
    print("tag", m.group(1), "->", "".join(re.findall(r"\(((?:[^()\\]|\\.)*)\)", m.group(2))))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 part2.py
config Default on: 0 off: 1
OCG: Ledger
tag OC1 -> burn5_ev3ry_r3v1s10n
```

The Ledger layer holds `burn5_ev3ry_r3v1s10n`. The layer can also be switched on by moving the OCG from the default off list to the on list, but extracting the marked content directly is simpler and does not need a renderer.

### Step 5: Part 3, the content removed in revision 2

In revision 2 the third part was blotted out, so the final file no longer contains it. Revision 1 still has the original content stream, so reading the page from `rev1.pdf` brings it back.

```console
# part3.py, read the text from revision 1 and find the removed part
import re
import pikepdf

def content_of(page):
    c = page.Contents
    return b"".join(s.read_bytes() for s in c) if isinstance(c, pikepdf.Array) else c.read_bytes()

rev1 = pikepdf.open("rev1.pdf")
text = content_of(rev1.pages[0]).decode("latin-1")
print("revision 1 text:", re.findall(r"\(((?:[^()\\]|\\.)*)\)\s*Tj", text))

final = pikepdf.open("PaperTrail.pdf")
print("present in the final file:", "21c91b0e" in content_of(final.pages[0]).decode("latin-1"))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 part3.py
revision 1 text: ['21c91b0e']
present in the final file: False
```

The third part is `21c91b0e`, and the check against the final file confirms it was taken out in revision 2.

### Step 6: Join the three parts

Part 1 from the font, part 2 from the optional content group, part 3 from revision 1, in that order.

```console
part1 = "p4p3r_tr41l_n3v3r"
part2 = "burn5_ev3ry_r3v1s10n"
part3 = "21c91b0e"

flag = "RAIJIN{" + part1 + part2 + part3 + "}"
print(flag)
```

The script prints the flag, and the three parts line up with the order the chain gave them.

## Flag

```
RAIJIN{p4p3r_tr41l_n3v3r_burn5_ev3ry_r3v1s10n_21c91b0e}
```

## Lessons Learned

- A PDF that shows one page can still be three files. Counting `%%EOF` markers and reading the `/Prev` chain in the trailer is the first move on any document that feels too simple.

- Truncating at the first `%%EOF` rebuilds the original revision as a valid PDF, and that is the cheapest way to recover removed content.

- ToUnicode is a claim about what the codes mean, not the truth. The Differences array and the embedded font program describe the actual painted glyphs.

- Optional content groups hide text from every viewer, not only from the text extractor. The layer list in `/OCProperties` says which layers exist and what their default state is.

- Extraction is never one operation. This file needed three different parsers, and any one of them on its own returned nothing useful.

## References

- The PDF specification, ISO 32000, on incremental updates, the `/Prev` trailer entry and optional content groups

- `qpdf` for the xref chain and object inspection, `https://qpdf.readthedocs.io/`

- `pikepdf` for reading objects and content streams, `https://pikepdf.readthedocs.io/`

- `fontTools` for the embedded font program and the reverse glyph to character mapping, `https://fonttools.readthedocs.io/`

- `pdftotext` and `pdfinfo` from poppler for the baseline extraction

---
