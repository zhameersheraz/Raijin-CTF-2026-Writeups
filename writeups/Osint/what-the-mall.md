---
title: "What the Mall"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "ruur"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/what-the-mall"
---

# What the Mall

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/what-the-mall) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

One photo and one question: work out which shopping mall the photo was taken at, in which city, and in which month and year. The flag format follows the platform's own example style, `SM<City><Branch>_<City>_<Month><Year>`, so the answer needs a branch, a city and a date.

Original challenge description:

> A Familiar Place An image of a familiar establishment holds clues to its location. Use the visible landmarks and your OSINT skills to identify the exact SM branch, its city, and the month and year the image was captured. Can you find the location? Flag Format: RAIJIN{Mall_City_MonthYear}

`Author: ruur`

**What was provided:** a single photograph of a mall facade and the question that goes with it.

![The photograph of the mall that came with the challenge](../../site/assets/artwork/what-the-mall.png)

*The photograph of the mall that came with the challenge*

The photo is a steep upward shot of a modern mall facade against a bright sky with cumulus clouds. Top left is the round blue **SM** disc, and the branch-identifying letters underneath it are **blurred out by the author**. On the right edge, tilted about 43 degrees, hangs a tall vertical banner for a shabu-shabu restaurant, with parts of it scribbled over in blue marker.

## Initial Analysis

The obvious route is to identify the building from its architecture, since the branch name is blurred. That route is a trap, and the banner is the way out.

The banner is a tenant advertisement, and tenant advertisements print their own address. It is also tilted, so the first job is to de-rotate it and isolate the text channels, because the background is bright sky and the banner is the only thing with contrast.

```console
(zham㉿kali)-[/media/sf_downloads]
$ nano derotate.py
```

```console
from PIL import Image

img = Image.open("challenge.png")          # the photo region of the CTFd screenshot
img = img.crop((46, 303, 740, 733))        # strip the platform chrome

# the banner runs down the right edge, tilted about 43 degrees counter-clockwise
banner = img.crop((520, 0, img.width, img.height)).rotate(-43, expand=True, fillcolor=(0, 0, 0))
banner.save("banner_derotated.png")

# the red headline and the black text block have very different channels, so pull them apart
r, g, b = banner.convert("RGB").split()
r.point(lambda v: 255 if v > 110 else 0).convert("L").save("headline_red.png")
banner.save("banner_black.png")
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 derotate.py
```

## Methodology

1. De-rotate the banner and read the tenant block, which contains the mall name and the city.

2. Cross-check the facade and the banner against Google Street View for that mall.

3. Take the month and year from the Street View **image capture date** that the Maps UI shows.

## Exploitation / Solution

### Step 1 — Read the banner

De-rotated, the banner reads: Red headline:

> **ULTIMATE** **SHABU SHABU** **AND GRILL** **EXPERIENCE**

Black text block below it:

```console
UGL BLDG B
(0917) 314-8888
(02) 8845-4647
```

and lower on the banner, next to the food photos, the tenant line:

```console
TONG YANG PLUS (UG/F Bldg B, SM City Bicutan, Parañaque)
```

That single line names both the mall and the city. Nothing else in the photo was needed. The two phone numbers agree with the location. `(0917)` is a Philippine mobile prefix, and the landline `(02) 8845-4647` uses the Metro Manila area code. A Cebu mall would carry `(032)`.

### Step 2 — Confirm on Google Street View

Searching for SM City Bicutan on Google Maps and dropping into Street View gives the same facade: the same round blue SM disc with the blue **CITY BICUTAN** letters underneath it, and the same vertical shabu-shabu banner hanging on the right edge of the building. The blurred lettering under the SM disc in the challenge photo is exactly where "CITY BICUTAN" sits in the Street View shot. Same building, same banner, same tenant.

### Step 3 — Take the month and year from the Street View capture date

Google Maps shows the capture date of a Street View panorama in the UI. For this facade it reads **Jan 2022**, which is the month and year the photo was taken.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat note.txt
Banner: ULTIMATE SHABU SHABU AND GRILL EXPERIENCE
UGL BLDG B / (0917) 314-8888 / (02) 8845-4647
TONG YANG PLUS (UG/F Bldg B, SM City Bicutan, Parañaque)
Street View capture date shown in Maps UI. Image capture: Jan 2022
Flag: RAIJIN{SMCityBicutan_Paranaque_January2022}]
```

### Step 4 — Assemble the answer

```console
RAIJIN{SMCityBicutan_Paranaque_January2022}
```

## Flag

```
RAIJIN{SMCityBicutan_Paranaque_January2022}
```

![The photograph of the mall](../../site/assets/what-the-mall-1.jpg)

*The photograph of the mall*

## Lessons Learned

- Read every word on the banner before you match a building. The branch name was deliberately blurred, and that is exactly what pushes you into an architecture-matching rabbit hole. A tenant ad prints its own address, and that address was the answer.

- De-rotate before you read. The banner sits at about 43 degrees in the frame, and text that is rotated and low resolution will not OCR cleanly until it is straightened. Pulling the red channel out separately cleaned up the headline further.

- Phone prefixes are geolocation. `(0917)` for the mobile and `(02)` for the landline put the banner in Metro Manila, which ruled out the other SM malls I was considering before I ever opened Maps.

- Google Street View is a date oracle. The Maps UI exposes the capture date of a panorama, which is a far more direct route to "which month and year" than trying to date a banner from the tenant's opening announcements.

- A blurred logo is not the same as a missing answer. The SM disc was blurred, but the shape, the colour and the surrounding panel layout still had to match a real facade, and there are dozens of SM malls. The banner is what narrows it to one.

## References

Tools used:

---
