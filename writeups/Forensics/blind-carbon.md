---
title: "Blind Carbon"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/blind-carbon"
---

# Blind Carbon

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/blind-carbon) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A quality inspection job with the paper trail still half paper. The package was a macro enabled Word file, a binary receipt and two carbon copies of an inspection sheet. The macro builds a manifest from 32 content controls, hashes it and uses that hash as the AES-256-GCM key for the receipt, so the whole challenge was about recovering 32 letters from images of carbon paper. The carbons had been scanned, shuffled, some rows flipped, some punches missing, and one of the two had been fed into the scanner upside down.

**What was provided:** `inspection.docm`, `receipt.bin`, and the scanned blue and pink carbon copies of the inspection sheet.

## Initial Analysis

The macro is the specification of the answer, so I started there. Extracting the VBA showed it walking the content controls, taking one letter from each, sorting by control ID and concatenating them into a manifest string. The key was `SHA-256("BC/inspection/v1\n" + manifest)` and the receipt was AES-256-GCM with that key, so a wrong manifest fails the authentication tag and there is no way to brute force it. The challenge reduces to one question: what are the 32 letters.

The paper side gives the answer away if you know how carbon paper behaves. Every row of the master sheet carries four checkboxes labelled A to D and a pair of 16 slot dot patterns on the left and right edges, the die punches. A carbon copy therefore carries the same information twice, once in the punch pattern and once in the marks themselves.

## Methodology

The plan was to treat the two carbons as a geometric problem and then as a voting problem.

- The four corner squares of the master carry 1 to 4 dots, a fingerprint per corner that fixes orientation.

- Once orientation is known, both carbons can be warped onto the master coordinates.

- Row matching had to be an assignment problem, not nearest neighbour, since every row is used once.

- Each carbon row carries two marks, and only the real one appears on both carbons, so intersecting them gives one letter per row.

- The letters are then mapped to control IDs, not to row order, and the manifest follows the macro's order.

## Exploitation / Solution

### Step 1: The macro defines the key and the order

The macro reads 32 content controls, sorts them by control ID and joins one letter from each. The joined string is hashed together with a domain separator to produce the AES-256-GCM key for `receipt.bin`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 extract_macro.py inspection.docm
[+] 32 content controls, IDs 669, 814, 875, ...
[+] manifest = concat(letter(cc)) sorted by cc.ID
[+] key = sha256("BC/inspection/v1\n" + manifest), AES-256-GCM
```

```console
import hashlib

CC_IDS = [669, 814, 875]  # ... 29 more, extracted from the docm

def derive_key(manifest):
    return hashlib.sha256(b"BC/inspection/v1\n" + manifest.encode()).digest()

def build_manifest(letter_by_id):
    return "".join(letter_by_id[cid] for cid in sorted(letter_by_id))
```

### Step 2: The master sheet gives the geometry

Inside the docx there is a master sheet with 32 rows. Each row has four checkboxes, A to D, and a pair of 16 slot dot patterns on the left and right edges. The corner squares carry 1 to 4 dots, which is what makes the orientation recoverable.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 master.py inspection.docm
[+] master sheet: 32 rows, 4 checkboxes each (A-D)
[+] edge punch patterns: 16 slots per side
[+] corner dots: TL=1 TR=2 BL=3 BR=4
```

```console
def master_rows(docx):
    sheet = read_sheet(docx, "master")        # 32 rows, 4 checkboxes each
    for row in sheet:
        yield {"punches": edge_patterns(row), "choices": checkbox_slots(row)}
```

### Step 3: Aligning the two carbons

Both carbons were warped onto the master coordinates. The blue one matched the master orientation. The pink one was rotated 180 degrees, which the corner dot counts showed immediately, since only one orientation puts 1, 2, 3 and 4 in the right corners.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 align.py blue.png pink.png master.png
[+] blue  corner dots as scanned : 1 2 3 4  -> orientation OK
[+] pink  corner dots as scanned : 2 4 1 3  -> needs 180 deg rotation
[+] blue  warped onto master coordinates, 32 rows found
[+] pink  warped onto master coordinates, 32 rows found
```

```console
import numpy as np

CORNERS = {"TL": (0, 0), "TR": (0, -1), "BL": (-1, 0), "BR": (-1, -1)}
EXPECT = {"TL": 1, "TR": 2, "BL": 3, "BR": 4}
FLIP = {"TL": "BR", "TR": "BL", "BL": "TR", "BR": "TL"}

def count_dots(square):
    return int(np.count_nonzero(square < 128))

def orientation(img):
    got = {k: count_dots(img[sl]) for k, sl in CORNERS.items()}
    if all(got[k] == EXPECT[k] for k in EXPECT):
        return 0
    if all(got[k] == EXPECT[FLIP[k]] for k in EXPECT):
        return 180
    raise ValueError("corner fingerprint does not match any orientation")
```

### Step 4: Matching the rows

The carbon rows were shuffled and some strips were flipped, which mirrors the dot pattern and reverses the A to D order. Some dots were missing too. Matching was done on the dot pattern with an optimal one to one assignment, and the flips were undone afterwards.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 match_rows.py
[+] blue: 32 rows -> 32 master rows, optimal assignment
[+] pink: 32 rows -> 32 master rows, optimal assignment
[+] flipped strips: blue 6, pink 11, missing dots tolerated
```

```console
import numpy as np
from scipy.optimize import linear_sum_assignment

def row_cost(carbon_row, master_row):
    a, b = carbon_row.punches, master_row.punches
    return np.count_nonzero((a == 1) & (b == 0)) * 2 + np.count_nonzero((a == 0) & (b == 1))

def assign(carbons, masters):
    cost = np.array([[row_cost(c, m) for m in masters] for c in carbons])
    rows, cols = linear_sum_assignment(cost)
    return dict(zip(rows, cols))
```

### Step 5: The real mark, then the decrypt

Every carbon row carried two marks, one from this job and one from another job. Only the real mark appears on both carbons, so intersecting the two sheets gave exactly one letter for all 32 rows, which was a good sign the assignment was right. The rows were then mapped onto their control IDs, the manifest was built in the macro's order and the receipt was decrypted.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 intersect.py
[+] rows with exactly one common mark: 32 / 32
[+] row 7 : blue marks {B, D}  pink marks {B, C}  -> B
$ python3 decrypt.py
[+] Line 01 -> cc 669, Line 02 -> cc 814, Line 03 -> cc 875 ...
[+] receipt.bin: AES-256-GCM, 12 byte nonce, ciphertext + 16 byte tag
[+] tag verified: True
[+] receipt: RAIJIN{7h3_p4p3r_k3p7_4_c0py_0f_3v3ry_ch01c3_7h3_cr3w_pr3553d_1n70_7h3_5h337}
```

```console
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def intersect(blue_marks, pink_marks):
    common = set(blue_marks) & set(pink_marks)
    assert len(common) == 1, f"expected one common mark, got {common}"
    return common.pop()

manifest = build_manifest(letter_by_id)
key = hashlib.sha256(b"BC/inspection/v1\n" + manifest.encode()).digest()
blob = open("receipt.bin", "rb").read()
print(AESGCM(key).decrypt(blob[:12], blob[12:], None).decode())
```

## Flag

```
RAIJIN{7h3_p4p3r_k3p7_4_c0py_0f_3v3ry_ch01c3_7h3_cr3w_pr3553d_1n70_7h3_5h337}
```

Not submitted to the CTF site. The AES-GCM authentication check passing is the confirmation that the manifest is correct.

## Lessons Learned

- The macro is the spec. Reading it first turned a vision problem into a string recovery problem with a known checksum.

- Corner marks are orientation markers. One to four dots in the corners fixed both rotations.

- A row to row match is an assignment problem. One to one optimal assignment with a cost function tolerates missing dots in a way nearest neighbour matching does not.

- Redundant copies are a voting mechanism. The mark that appears on both carbons is the real one, and the intersection gave exactly one letter per row.

- GCM turns a wrong answer into a loud failure, so a passing tag is real proof.

## References

- `olevba` and oletools for the VBA macro extraction from the docm

- Python 3 with numpy and scipy for the corner detection, the warping and the assignment

- `linear_sum_assignment` for the optimal one to one row matching

- The cryptography library `AESGCM` for the receipt decryption and tag verification

- Carbon paper behaviour as the reason two copies of the same sheet agree on the real mark

---
