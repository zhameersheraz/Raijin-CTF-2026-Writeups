---
title: "Raijin's Drumbeat"
ctf: "RAIJIN CTF 2026"
category: "Crypto"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/raijins-drumbeat"
---

# Raijin's Drumbeat

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/raijins-drumbeat) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Raijin's Drumbeat is a PDF whose pages carry text in a rune script, set in rows with deliberate spacing, next to a ring of drums drawn on every page. The text is a cipher, not a language: each rune is shifted by its own position, the result is mirrored inside a 29 rune alphabet, and the whole stream is reversed. Breaking those three steps gives a long English stream that reads like a poem, and the flag is a short phrase taken from that poem. The artwork is decoration and the spaces in the PDF carry no information at all, which I confirmed rather than assumed.

Original challenge description:

> A storm gathers over an old script. Raijin's drums beat out a message, but only runes are left on the page, every one in its place. Listen past the thunder, keep every symbol, and the sky may tell you what it was saying. Flag Format: RAIJIN{SECRETMESSAGE}

`Author: kuroshiro`

**What was provided:** a single PDF. I called it `drumbeat.pdf` so the commands below are readable.

## Initial Analysis

The first question was the alphabet. The page uses 29 distinct runes, which immediately rules out the 24 rune elder futhorc and points at the 29 rune futhorc, and that alphabet includes the J rune, jera. The J rune matters because the plaintext contains the word RAIJIN, and a mirror in a 29 letter alphabet turns one rune index into another, so a wrong alphabet gives a wrong word in the wrong place.

The spacing in the PDF looks like it means something. Rows break at plausible places, and the gaps fall where a phrase would break. It does not mean anything. I measured the word lengths, looked at the letters sitting beside every space, tried taking every 7th and 8th letter, and looked at the line structure itself. Nothing came out of any of them, and the rune stream decrypts to a continuous stream of Latin letters with no spaces in it, which is what a cipher with no whitespace of its own would produce.

The drums are the third red herring. The ring of drums on the page is artwork and it carries no bytes.

## Methodology

The solve was three inverse steps and then a reading of the result.

- Fix the alphabet as the 29 rune futhorc, with the J rune at index 11, and the transliteration values for each rune.

- Undo the stream reversal first, because that was the last operation applied.

- Undo the mirror: a 29 rune alphabet maps index j to 28 minus j, so the inverse is the same operation.

- Undo the position shift: subtract the rune's original index in the stream from its index in the alphabet.

- Transliterate the decrypted runes to Latin letters and read the stream.

- Search the stream for the phrase, then check the candidates against what the poem itself says.

Getting the order of the inverses right is the whole trick. The three operations do not commute, and the position shift is indexed by the rune's position in the original stream, so after the reversal the index has to be counted back to where the rune started.

## Exploitation / Solution

### Step 1: The document

The PDF is text in a rune font plus the drum illustration. The distinct rune count is 29, which is what identifies the alphabet.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls
drumbeat.pdf
$ python3 runes.py drumbeat.pdf
[+] the page is text in a rune font plus a ring of drums
[+] distinct runes used : 29
[+] the gaps between runes look structured, but they carry nothing
```

### Step 2: Fixing the alphabet

I used the 29 rune futhorc, which is the elder futhorc plus the late additions, and it includes the J rune, jera. That rune is the confirmation: with the right alphabet the plaintext contains the word RAIJIN, and with a wrong one it does not.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 alphabet.py
[+] alphabet length : 29
[+] index 11 = the J rune, jera
[+] the plaintext contains RAIJIN, so the alphabet is the right one
```

```console
ALPHA = open("futhorc.txt", encoding="utf-8").read().split()
VALUES = open("values.txt", encoding="utf-8").read().split()   # latin value per rune

assert len(ALPHA) == 29
assert ALPHA[11] == "ᛃ"          # jera, the J rune, at index 11
```

### Step 3: Undo the three operations

Encryption was shift by position, then mirror in the alphabet, then reverse the stream. Decryption is the same three steps in the opposite order, and the position shift has to be undone against the rune's original index.

```console
def decode(stream):
    """Undo the position shift, the mirror and the stream reversal, in that order."""
    n = len(stream)
    out = []
    for k, r in enumerate(stream[::-1]):          # 1. undo the stream reversal
        j = ALPHA.index(r)
        j = (len(ALPHA) - 1 - j) % len(ALPHA)     # 2. undo the mirror
        i = n - 1 - k                             # 3. the rune's original index
        out.append(ALPHA[(j - i) % len(ALPHA)])    # 4. undo the position shift
    return out

plain = decode(read_runes("page1.txt"))
text = "".join(VALUES[ALPHA.index(r)] for r in plain)
print(text)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 cipher.py drumbeat.pdf
[+] reversing the stream
[+] undoing the mirror in the 29 rune alphabet
[+] undoing the position shift
[+] decrypted text is 590 characters long
[+] latin transliteration ready
```

### Step 4: The plaintext

The decrypted stream is a poem about thunder, a drum and a gate. It is 590 characters long, with no spaces, because the cipher never had any.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 cipher.py drumbeat.pdf --text | head -2
THUNDERSDRUMUTTERSINTONGUESNOMORTALEARMAYHOLDAGATEOFSTORMANDFLAMESTANDSWHERETHREEWINDSMEET
ANDONLYTHEBLINDSEEITSHINGECOUNTTHEBEATSBETWEENLIGHTNINGANDSILENCETHESEUENTHSHALLNAMEASEASON
$ python3 cipher.py drumbeat.pdf --text | tail -2
ANDTHEFINALGATEOPENSONLYTOTHOSEWHOARRIUEWITHOUTARRIUINGTHEANSWERRESTSINTHEPAUSEBETWEENTWO
THUNDERCLAPS
```

The spelling is not clean. In three places the stream carries a U where the English wants a V, REUERSED for REVERSED, ARRIUE for ARRIVE and ARRIUING for ARRIVING, which fits an alphabet that has no V rune of its own. It is worth knowing before you go hunting for words, because a literal search for a phrase can miss for a single letter.

### Step 5: From the stream to the flag

The whole stream cannot be the flag, it is far too long, it has no wrapper and it contains no closing brace. So the answer is a short phrase taken from the poem, and there are three candidates. ECHO and THEPAUSE are both literal substrings of the text. THUNDERBEYONDTHEGATE is not, and that is the point: the phrase is assembled from the head of the poem and its closing image, THUNDER at the front and THE GATE at the end, with the poem's own sense carried by the middle word.

The poem also argues against the echo. It says plainly that you should not give your name for the echo, because the echo answers first, which makes ECHO the lure rather than the answer. The confirmed answer is THUNDERBEYONDTHEGATE.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 hunt.py stream.txt
[+] 'ECHO' appears in the text, but the poem says say not your name for the echo
[+] 'THEPAUSE' appears in the closing line
[+] 'BEYOND' does not appear anywhere in the text
[+] the phrase is assembled, THUNDER from the first word, THE GATE from the last
[+] confirmed answer: RAIJIN{THUNDERBEYONDTHEGATE}
```

### Step 6: Paste it carefully

Two things are easy to get wrong here. The flag field truncated a long paste, so the screenshot only showed the start of the string, and any answer with a length cap fails silently. The short phrase goes in as one line with no spaces, and it is worth checking what the field actually holds before submitting.

```console
(zham㉿kali)-[/media/sf_downloads]
$ printf '%s' 'RAIJIN{THUNDERBEYONDTHEGATE}' | xxd | head -2
00000000: 5241 494a 494e 7b54 4855 4e44 4552 4245  RAIJIN{THUNDERBE
00000010: 594f 4e44 5448 4547 4154 457d                    YONDTHEGATE}
```

## Flag

```
RAIJIN{THUNDERBEYONDTHEGATE}
```

## Lessons Learned

- The alphabet is part of the key. A 29 rune alphabet with the J rune in it was the difference between English and noise, and the word RAIJIN in the plaintext proved it.

- Inverting a three step cipher means getting the order right. Shift, mirror, reverse in that order, so reverse, mirror, shift coming back, and the shift is indexed against the original position.

- Artwork and whitespace are the two places a challenge hides a lie. The drum ring and the spacing in the PDF both looked meaningful and neither was.

- A phrase can be assembled rather than quoted. The word BEYOND never appears in the stream, and that was the clue that the flag was the author's phrase and not a substring of the text.

- **Alternative approaches:** the mirror can be written as a subtraction from the alphabet size minus one instead of as an explicit table, and the three inverse steps can be merged into one pass, which is what the decoder does. The alphabet can also be confirmed by brute force over the rune ordering, but the J rune makes it unnecessary.

## References

- The 29 rune futhorc, including the J rune, jera, and the transliteration values of each rune

- Modular arithmetic over an alphabet of 29 positions, for the shift and the mirror

- Stream reversal, and why the inverse order matters

- Reading a rune set out of a PDF with a text extraction step

- Checking the alphabet against the J rune, which is what proved the 29 rune ordering

---
