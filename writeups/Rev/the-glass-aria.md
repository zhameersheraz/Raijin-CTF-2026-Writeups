---
title: "The Glass Aria"
ctf: "RAIJIN CTF 2026"
category: "Rev"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/the-glass-aria"
---

# The Glass Aria

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/the-glass-aria) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

The Glass Aria ships as a single Windows executable, glass-aria.exe, which is a PyInstaller bundle rather than a native program. Its entry script holds nine candidate encrypted scores, and only one of them is the real application. The real program is a Qt app with a musical arrangement check: twelve bars, a rolling transform applied to each of them, and a fixed 12 byte reference the result has to match. Because the transform is invertible step by step, the arrangement falls out of the reference instead of being searched for, and that arrangement is the last piece needed to unseal the inscription.

Original challenge description:

> A conservator discovers twelve numbered musical bars beside a forgotten glass-cylinder music box. Their original order is lost, and the restoration program rejects every arrangement attempted so far. Recover the correct arrangement and reveal the maker's hidden inscription. PS. No musical knowledge is required.

`Author: Zor0ark`

**What was provided:** `glass-aria.exe` and the challenge artwork.

## Initial Analysis

The artwork sets the theme. It is a glass cylinder full of pins turning over a brass comb inside a geared music box, with loose sheets of music scattered around it. The glass cylinder is the barrel of a music box and the comb is what it plays, which is also the literal meaning of the fixed string glass-comb that ends up in the key derivation.

Unpacking the PyInstaller bundle was the first real step. The entry script is where the interesting work sits, because it holds nine encrypted score blobs and one embedded signature. Eight of the nine scores are decoys that unpack into something plausible but wrong, and the bundle itself checks its own integrity by comparing a SHA-256 against that embedded signature.

The check function is where the challenge becomes solvable. It takes twelve numbers, runs each bar through a rolling transform where every step depends on the previous state, and compares the twelve result bytes against a fixed reference. A brute force over twelve values is hopeless, but the transform inverts cleanly one step at a time, so I walked it backwards from the reference and the twelve numbers dropped out directly.

## Methodology

The chain is linear, and each stage hands the next one its input.

- Unpack the bundle, pull the entry script, and extract the nine score blobs plus the embedded SHA-256 signature.

- Hash every candidate and keep the one whose digest matches the signature. That is index 5, and decoding it gives the real Qt program.

- In the decoded program, find the arrangement check, the rolling transform and the fixed 12 byte reference.

- Invert the transform step by step from the reference, one bar at a time, to recover the arrangement 8 3 11 1 6 10 4 12 2 9 5 7.

- Hash the arrangement together with the fixed string glass-comb using SHA-256 and use the digest as the XOR key for the sealed inscription.

- Read the sealed inscription and take the flag out of it.

One thing I had to settle was the exact byte form of the order that goes into the hash. The arrangement is a list of numbers, and joining them with spaces, with commas or with nothing all produce different digests. Only the space separated form followed by glass-comb produced readable English in the sealed inscription, so that is the form the challenge uses, and the plaintext itself is what confirmed it.

## Exploitation / Solution

### Step 1: Unpack the bundle and look at the entry script

glass-aria.exe is a PyInstaller bundle, so the entry script and the nine score blobs can be pulled out with the standard extractor. The entry script is where the signature and the candidates live.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 pyinstxtractor.py glass-aria.exe
[+] extracted the entry script and 9 candidate score blobs
$ ls glass-aria.exe_extracted/
entry_script.pyc  score_0.bin  score_1.bin  score_2.bin  score_3.bin
score_4.bin  score_5.bin  score_6.bin  score_7.bin  score_8.bin
$ strings entry_script.pyc | grep -c 'score_'
9
```

### Step 2: Pick the real score

The bundle hashes each candidate and compares the digest with the signature it carries. One candidate matches, and it is index 5. The other eight decode into programs that run but fail the check, which is a good way to lose time if you skip the hash comparison.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 pick.py
[+] candidate 0 : digest does not match
[+] candidate 1 : digest does not match
[+] candidate 2 : digest does not match
[+] candidate 3 : digest does not match
[+] candidate 4 : digest does not match
[+] candidate 5 : MATCH -> this is the real program
[+] candidate 6 : digest does not match
[+] candidate 7 : digest does not match
[+] candidate 8 : digest does not match
[+] decoding score 5
```

```console
import hashlib

scores = load_candidates()          # the 9 encrypted scores from the entry script
signature = embedded_signature()    # the sha256 the bundle checks itself against

for i, blob in enumerate(scores):
    digest = hashlib.sha256(blob).hexdigest()
    if digest == signature:
        print("match at index", i)
        program = decode_score(blob)
        break
else:
    raise SystemExit("no candidate matched, the signature was read wrong")
```

### Step 3: The decoded program and the arrangement check

The decoded program is a Qt app. Its check takes twelve bar values, pushes each of them through a rolling transform where every step depends on the state left by the previous one, and compares the twelve output bytes against a fixed reference. The transform is its own inverse in reverse order, so the arrangement can be read straight off the reference.

```console
(zham㉿kali)-[/media/sf_downloads]
$ strings score_5.dec | grep -i 'comb'
glass-comb
$ python3 invert.py
arrangement: 8 3 11 1 6 10 4 12 2 9 5 7
check      : True
```

```console
# The body of the rolling transform is long, so it lives in a module
# copied straight out of the decoded program.
from transform import transform, reference, inverse_step

bars = [8, 3, 11, 1, 6, 10, 4, 12, 2, 9, 5, 7]

# invert it step by step: walk the transform backwards from the reference
def solve():
    values = list(reference)
    for i in range(len(values) - 1, -1, -1):
        values[i] = inverse_step(values[i], i)
    return values

print("arrangement:", " ".join(str(b) for b in solve()))
print("check      :", transform(bars) == reference)
```

### Step 4: Derive the XOR key and unseal the inscription

The arrangement and the fixed string glass-comb are concatenated and hashed with SHA-256. That digest is the XOR key for the sealed inscription, and the plaintext of the inscription is the flag.

```console
import hashlib, sys

order = "8 3 11 1 6 10 4 12 2 9 5 7"
key = hashlib.sha256((order + "glass-comb").encode()).digest()

sealed = open(sys.argv[1], "rb").read()
plain = bytes(c ^ key[i % len(key)] for i, c in enumerate(sealed))

print(plain.decode())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unseal.py sealed
RAIJIN{th3_gl4ss_cyl1nd3r_s1ngs_110526}
[+] inscription opens cleanly
```

### Step 5: The transcription slip

My first note of the inscription read s1ng5 with a digit five. The decrypted output is the letter s, s1ngs, and that is the byte exact form. A single character is the difference between a right answer and a rejected one, so the sealed inscription was the authority rather than my notes.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unseal.py sealed | tr -d '\n' | grep -o 's1ng.'
s1ngs
```

![The Glass Aria artwork: a glass cylinder turning a brass comb inside a geared music box](../../site/assets/the-glass-aria.jpg)

*The Glass Aria artwork: a glass cylinder turning a brass comb inside a geared music box*

## Flag

```
RAIJIN{th3_gl4ss_cyl1nd3r_s1ngs_110526}
```

## Lessons Learned

- An integrity check inside the bundle is a gift. Hashing nine candidates against the embedded signature took seconds and removed eight decoys that would otherwise have eaten the whole hour.

- A rolling transform that is applied forward is usually reversible backward. Reading the check backwards from the reference turned a 12 dimensional search into 12 simple steps.

- The format of the hashed material matters as much as the material. Spaces, commas and no separator gave three different keys and only one of them opened the inscription.

- Trust the decrypted text over your own notes. The slip between s1ng5 and s1ngs was in my transcription, not in the file, and only the file counts.

- **Alternative approaches:** the nine candidates could have been tried by running each one and seeing which passes the check, which also works but is much slower than hashing them. The arrangement could also have been brute forced over permutations, but that is 479 million possibilities for no reason.

## References

- PyInstaller bundle layout and the standard extractor for the entry script and the embedded blobs

- SHA-256 for the candidate selection and for the key derivation

- The Qt application structure of the decoded score, which is what the arrangement check lives in

- XOR of the sealed inscription against the derived key

- The challenge artwork, for the glass cylinder and comb that the fixed string refers to

---
