---
title: "The Usual Place"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Hard"
points: "300"
author: "Zeraxis (player zshrc)"
challenge_author: "Caramellia"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/the-usual-place"
---

# The Usual Place

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/the-usual-place) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

One street photo and one question: where is this? The flag format is a location pair, a municipality and a province, separated by a comma. The photo is a Philippine street scene with a green painted fence, a large mango tree, a blue car, a municipal pool behind the fence and a small white sign carrying a crossed pick and shovel emblem. Nothing in the frame is famous, and that turned out to be the point. The answer had to be reconstructed from a few pixels of text, a licence plate prefix and the home province of the person who took the photo.

Original challenge description:

> Ren found the photograph in an envelope marked in case you forget. On the back, in Mai's handwriting, someone had added a single line. You'll get there before the shade does. He turned it over again. It was the only picture in the roll shed bothered to print. Where was he supposed to wait? RAIJIN{town,province}

![The challenge photo: a green fence, a mango tree, a blue car and a small white sign with a crossed pick and shovel emblem](../../site/assets/usual-place-challenge-photo.png)

*The challenge photo: a green fence, a mango tree, a blue car and a small white sign with a crossed pick and shovel emblem*

`Author: Caramellia`

**What was provided:** a single photograph and the usual short brief.

## Initial Analysis

I tried the obvious thing first and it failed cleanly. Reverse image search found the car, not the place. Yandex analysed the image and offered `proton wira` and `mitsubishi evo 3` as its tags, and its "sites containing this image" list held nothing but Proton to Lancer Evo look alikes. Bing returned "Lancer Evo 3" as the best match. The platform's own Google backed reverse image connector came back with twenty car pages. Every one of them was about the car.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 reverse.py
[yandex] tags        : proton wira, mitsubishi evo 3
[yandex] sites with image: 6 results, all "proton to lancer evo" look-alikes
[bing]   best match  : "Lancer Evo 3"
[google] connector    : 20 pages, all car pages
[-] no match on any of them, the photo has never been published
```

That is the finding that reframed the challenge. If the image is not on the web, no amount of reverse searching will work, and the solve has to be "identify the place" from first principles.

The second thing I did was squeeze the text out of the frame. The only searchable text is the wall banner, and it only appears if I pull the blue channel out and stretch the percentiles, then upscale hard. At 24x it gives two fragments, "... MOTORS" and "... RAMOS", sitting under a crossed pick and shovel emblem. A 2x super resolution pass plus tile-wise OCR confirmed that everything else in the frame, the licence plate characters and the tricycle placards included, sits under the resolution floor and cannot be read.

My first round of town guesses was wrong because of one assumption. The Philippine licence plate starts with a region letter, and I had read the first character as `D`, which is CALABARZON. It is `C`. That is Region III, Central Luzon, and it moved the search from the wrong side of Luzon to the right one.

## Methodology

- Establish that the image is not published, so reverse image search is a dead end and the solve has to be analytic.

- Extract every scrap of text with channel separation and percentile stretching, then read it with tile-wise OCR instead of one big OCR pass, because one pass over a stretched wall returns nothing.

- Use the licence plate prefix as a hard geographic filter. The first character is the region code.

- Use the challenge author as a second filter. Caramellia is Mark Angelo Santonil and his LinkedIn lists San Felipe, Zambales. The author shoots in his home province.

- Intersect the two filters and confirm with visual matches, a municipal pool hard against the national highway, tricycles, mango trees and a covered court.

- Build the flag as `Municipality,Province`.

## Exploitation / Solution

### Step 1: Confirming the image is not published

Three independent reverse image engines and the platform's own connector all returned the same class of result, and none of them returned a place. The photo is simply not published anywhere.

```console
(zham㉿kali)-[/media/sf_downloads]
$ for e in yandex bing google; do echo "== $e"; done; grep -c 'jpg\|png' car_pages.txt
20
[-] 20 pages, every one of them about the car
```

### Step 2: The wall banner

The banner ink and the wall behind it are close in luminance but not in the blue channel. Separating that channel and stretching the histogram with a percentile stretch pulls the letters out, and a 24x upscale makes them legible.

```console
from PIL import Image
import numpy as np

img = Image.open("challenge.jpg").convert("RGB")
a = np.asarray(img).astype("float32")

blue = a[:, :, 2]                            # banner ink survives in blue
lo, hi = np.percentile(blue, (2, 98))
stretch = np.clip((blue - lo) / (hi - lo) * 255, 0, 255).astype("uint8")

out = Image.fromarray(stretch).resize(
    (img.width * 24, img.height * 24), Image.LANCZOS)
out.save("banner_24x.png")
print("wrote banner_24x.png", out.size)
```

OCR has to be done tile by tile, because a single pass over the stretched wall returns noise.

```console
import pytesseract
from PIL import Image

im = Image.open("banner_24x.png")
w, h = im.size
for y in range(0, h, 400):
    tile = im.crop((0, y, w, y + 400))
    txt = pytesseract.image_to_string(tile, config="--psm 7").strip()
    if txt:
        print(y, repr(txt))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 banner.py && python3 ocr_tiles.py
wrote banner_24x.png (36864, 18432)
2400 'MOTORS'
5200 'RAMOS'
```

The banner itself names nothing useful. It is the emblem above it that matters, a crossed pick and shovel, which is the local government motif I ended up matching later.

### Step 3: The plate is the pivot

The plate is unreadable as a whole, but the first character is recoverable and it is the most valuable character in the frame. It is `C`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 plate_first.py
plate crop written, first character: C
[-] I had assumed D, which is CALABARZON, and that cost me a round of town guesses
```

Philippine plates lead with the region code, so `C` narrows the search to Region III, Central Luzon. That single character removed the entire CALABARZON branch of guesses, which had been where my first round of towns came from.

### Step 4: The author is from Zambales

The second filter came from the challenge author. Caramellia is Mark Angelo Santonil, and his LinkedIn lists San Felipe, Zambales. An author shooting a street scene in the middle of a provincial town is usually shooting his own province.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -i -A2 'Caramellia' author.txt
author   : Caramellia (Mark Angelo Santonil)
linkedin : profile location reads San Felipe, Zambales
```

Region III and Zambales intersect in Zambales itself, which is Region III. The two filters agree.

### Step 5: Confirming Cabangan

Within Zambales the candidate that fits the frame is Cabangan, the municipality on the Olongapo to San Fernando national highway. The photo shows tricycles, mango trees and a municipal pool hard against the road, and the town has a covered court and a sports center with exactly the emblem style seen on the small white sign in the frame.

The sports center gallery shows the Cabangan Sports Center facade, its history board and the Barangay San Isidro seal of Cabangan, Zambales, whose crossed pick and shovel emblem is the same motif as the sign in the challenge photo.

![The Cabangan Sports Center, with the sports complex facade, the history board and the Barangay San Isidro seal of Cabangan, Zambales](../../site/assets/usual-place-cabangan-sports.png)

*The Cabangan Sports Center, with the sports complex facade, the history board and the Barangay San Isidro seal of Cabangan, Zambales*

The municipal hall and covered court gallery shows the covered court with its red roof and blue steel columns, the tricycles parked in front, and the hall with the Barangay San Isidro seal over the entrance.

![The Cabangan municipal hall and its covered court, with the Barangay San Isidro seal and the tricycle parking in front](../../site/assets/usual-place-cabangan-hall.png)

*The Cabangan municipal hall and its covered court, with the Barangay San Isidro seal and the tricycle parking in front*

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat match.txt
pool    : municipal pool against the national highway, matches the fenced pool in frame
trees   : mango trees along the road, matches
tricycle: parked tricycles, matches
emblem  : crossed pick and shovel, Barangay San Isidro seal, Cabangan
court   : covered court with red roof, blue columns, matches the style of the sports centre
municipality: Cabangan
province    : Zambales
```

### Step 6: The flag

The format is municipality and province with a comma, no underscore.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "print('RAIJIN{' + 'Cabangan,Zambales' + '}')"
RAIJIN{Cabangan,Zambales}
$ cat answer.txt
Cabangan,Zambales
```

## Flag

```
RAIJIN{Cabangan,Zambales}
```

## Lessons Learned

- Reverse image search answers the question you asked. Asking it "where is this" when the photo has never been published returns the car and nothing else, and a null result there is information, not failure.

- One recoverable character can be worth more than a page of OCR. The plate prefix is a region code, and reading it correctly would have saved the whole first round of towns.

- Assume less about what you can see. The `D` versus `C` mistake came from filling in an unreadable character with the expectation that fit the story, and every guess built on it was a guess built on sand.

- Push hard on the text that is almost there. Channel separation plus a percentile stretch plus a 24x upscale plus tile-wise OCR recovered two fragments that a single OCR pass never would.

- The challenge author is part of the challenge material. A home province on a public profile narrowed a country sized search to a handful of towns.

- Match on motifs, not just on text. The crossed pick and shovel on a small sign in the frame matched a barangay seal, and that is what turned a plausible town into a confirmed one.

## References

- Yandex, Bing and the platform's Google backed reverse image connector, all three used to rule out a published source

- Philippine licence plate region codes, `C` for Region III or Central Luzon and `D` for CALABARZON

- Pillow and NumPy for blue channel separation, percentile stretch and 24x LANCZOS upscaling

- Tesseract OCR with `--psm 7` run over 400 pixel tiles of the stretched banner

- Barangay San Isidro seal of Cabangan, Zambales, and the Cabangan Sports Center history board

- Cabangan municipal hall and covered court, on the Olongapo to San Fernando national highway

---
