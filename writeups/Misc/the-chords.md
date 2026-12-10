---
title: "The Chords"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/the-chords"
---

# The Chords

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/the-chords) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

The challenge gave a guitar chord tab and a line of garbled text. The tabs are the key, not the music. Four chord shapes are drawn in the image, and one of them sits under a capo mark.

Original challenge description:

> A guitarist left behind a sheet of music. Be patient. Be methodical. Read what the candle reads. Flag format: RAIJIN{...}

`Author: drewbyte`

**What was provided:** a guitar chord tab and a line of garbled text.

![The guitar tab that came with the challenge](../../site/assets/artwork/the-chords.png)

*The guitar tab that came with the challenge*

The four shapes are A, D, G and C. The capo is on fret 2, which raises every note by two semitones, so the shapes sound as B, E, A and D. That gives a four letter key, `BEAD`, and the garbled text is a Vigenere ciphertext keyed with it.

The text mixes letters, digits and underscores. The digits and underscores are decoration, so the cipher only touches the letters and the rest of the string is carried through unchanged.

## Initial Analysis

I started with the image because the text alone gives nothing. Four chord shapes, each one drawn as a standard open chord diagram, and a capo marker clamped across the neck at fret 2: The capo was the first real signal. A capo changes the pitch but not the shape, so the chords in the image are not the chords that sound. That is exactly the kind of transformation that produces a short alphabetic key, and a Vigenere key has to be short and alphabetic.

The garbled text was `dl0rgt_x3lo_ul3_sw0sc`. The letters in it are in range a to z and nothing else is, which told me the alphabet was plain lower case with no substitution layer underneath. The digits and underscores sat exactly where a leetspeak flag expects them, so the structure of the plaintext was preserved by the cipher.

## Methodology

The order of work mattered, because the key comes from the music and not from the text.

- Read the shapes out of the tab, they are open position chords and the shapes are standard.

- Find the capo position, then transpose every shape by that many semitones.

- Test the resulting letters as a repeating Vigenere key against the ciphertext.

- Decrypt letters only, and leave digits and underscores exactly where they are.

## Exploitation / Solution

### Step 1: Read the four shapes

The tab shows four open chord diagrams. From left to right they are A, D, G and C.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls
chords.png  lyrics.txt
$ cat lyrics.txt
dl0rgt_x3lo_ul3_sw0sc
```

### Step 2: Apply the capo

The capo sits on fret 2. Every open string is pushed up two semitones, so each shape sounds a whole tone higher: A becomes B, D becomes E, G becomes A, C becomes D.

```console
# capo.py, transpose every shape by the capo fret
NOTES = ["C", "C#", "D", "D#", "E", "F",
         "F#", "G", "G#", "A", "A#", "B"]

shapes = ["A", "D", "G", "C"]     # read off the tab
capo   = 2                       # capo at fret 2

for shape in shapes:
    up = NOTES[(NOTES.index(shape) + capo) % 12]
    print(f"{shape} -> {up}")
print("key:", "".join(NOTES[(NOTES.index(s) + capo) % 12] for s in shapes))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 capo.py
A -> B
D -> E
G -> A
C -> D
key: BEAD
```

`BEAD` is the key. It is four letters, and it repeats over the ciphertext.

### Step 3: Decrypt, letters only

Vigenere decryption subtracts the key letter from the ciphertext letter, and the key advances only on letters. Digits and underscores are copied through, which is what keeps the flag layout intact.

```console
# vigenere.py
KEY = "BEAD"
CT  = "dl0rgt_x3lo_ul3_sw0sc"

def decrypt(text, key):
    out, k = [], 0
    for ch in text:
        if ch.isalpha():
            base = ord("a") if ch.islower() else ord("A")
            shift = ord(key[k % len(key)].lower()) - ord("a")
            out.append(chr((ord(ch) - base - shift) % 26 + base))
            k += 1
        else:
            out.append(ch)
    return "".join(out)

plain = decrypt(CT, KEY)
print(plain)
print("letters only:", "".join(c for c in plain if c.isalpha()))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 vigenere.py
ch0rds_t3ll_th3_st0ry
letters only: chrdstllthstry
```

The plaintext keeps the leetspeak layout of the ciphertext exactly, digit for digit and underscore for underscore, and the letters line up one to one with `ch0rds_t3ll_th3_st0ry`.

### Step 4: Sanity check the key

The key is also readable in the image, so it is worth checking the transposition against the other reading of the shapes. With the capo on fret 2 the shapes sound B, E, A, D, and that key reproduces the leetspeak flag exactly, while the other readings give noise.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 - <<'EOF'
from vigenere import decrypt
CT = "dl0rgt_x3lo_ul3_sw0sc"
for capo, key in ((0, "ADGC"), (2, "BEAD"), (3, "CEAF")):
    print(f"capo {capo} key {key}: {decrypt(CT, key)}")
EOF
capo 0 key ADGC: di0let_u3fm_ui3_mu0sz
capo 2 key BEAD: ch0rds_t3ll_th3_st0ry
capo 3 key CEAF: bh0rbr_t3lj_sh3_sr0qy
```

## Flag

```
RAIJIN{ch0rds_t3ll_th3_st0ry}
```

## Lessons Learned

- Read the music before the cipher. The capo was the only source of the key and it was a picture, so the image was the first real input, not decoration.

- A capo transposes by a fixed number of semitones and leaves the shape alone. That is a two line transformation once you know the shapes.

- Mixed alphabets mean partial encryption. Advancing the key only on letters, and copying digits and underscores, is what kept the flag layout readable.

- A flag in leetspeak hides a short plaintext. Once the digits are set aside the words appear, and a wrong key gives noise rather than a near miss.

## References

- Vigenere cipher, `https://en.wikipedia.org/wiki/Vigen%C3%A8re_cipher`

- Capo and the capo position, `https://en.wikipedia.org/wiki/Capo`

- Guitar chord shapes, open position A, D, G and C

- Python string handling for modular letter arithmetic, `ord` and `chr`

---
