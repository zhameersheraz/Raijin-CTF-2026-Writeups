---
title: "Gutom Mode!"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "ruur"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/gutom-mode"
---

# Gutom Mode!

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/gutom-mode) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A conference, a first restaurant, a last plate. The venue is in the open, the food is a photo match against a restaurant's own gallery, and both answers sit a few minutes apart on foot.

Original challenge description:

> After Day 1 of a major local hacking conference, our team Shinigami.PH decided to look for something good to eat. We were walking around and asking people what they would recommend. Someone mentioned a place with the same name as a famous Filipino talk show. It was around an area with several banks nearby. We checked it out, but it was a little too expensive for us. So we decided to keep walking until we found another place to eat. Where did we end up? Flag format: RAIJIN{Event_FirstRestaurant_FinalRestaurant}

`Author: ruur`

**What was provided:** the brief, the name of the talk show to look for, and the food photograph taken inside the restaurant.

![The photograph of the food from the challenge](../../site/assets/artwork/gutom-mode.png)

*The photograph of the food from the challenge*

The challenge image is a food photo taken inside a restaurant, and the flag wants three slots: the event, the first restaurant and the final restaurant.

## Initial Analysis

There is no text to read in the photo, only dishes on a table. The first thing I looked for was a plate or a menu that could carry a name, and there is none, so the image is not the first step. The picture is the last step: it identifies the restaurant.

That flips the order of work. The event had to be identified first, because the first restaurant is named after a person and that person points at the event. The other half is the photo match.

## Methodology

- The event is the Philippines' largest hacking conference, ROOTCON 20, Sept 23 to 25 2026 at the Royce Hotel and Casino in Clark, Pampanga. The official schedule labels Sept 23 "Day Ø" and Sept 24 "Day 1", which is how I confirmed the edition.

- "Tito Boy" is Boy Abunda's other name, the King of Talk, the most famous Filipino talk show host. The venue with that name is Tito Boy by Chef Bong Sagmit in Berthaphil Clark Center, Angeles City, a Michelin Bib Gourmand, which is "a little too expensive for us".

- The challenge photo matched the Google Maps gallery of The Original Pares Clark: the same wood grain table, the same orange bowl with two calamansi, the same white bowl of braised beef in dark gravy, the same pancit canton plate, and the same red and black bag at the frame edge. The review chips even include "beef pares".

- Both restaurants are in the same complex, Clark Center / Berthaphil, a few steps apart, so the walk in the story is literal.

## Exploitation / Solution

### Step 1: Identify the event

ROOTCON is the event the challenge window sits in, and the 20th edition ran in Clark in September 2026.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s "https://rootcon.ph/schedule/" | grep -oE "Sep 2[0-9]|Day .|Royce Hotel[^<]*"
Sep 23
Day Ø
Sep 24
Day 1
Royce Hotel & Casino, Clark, Pampanga
```

Token: `ROOTCON20`. Acronyms keep their capitals.

### Step 2: The first restaurant

"Tito Boy" is a nickname, and the only restaurant with that name in the area is Tito Boy by Chef Bong Sagmit, Pavilion 10, Berthaphil Clark Center.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s "https://www.google.com/maps/search/tito+boy+berthaphil+clark+center" | grep -oE "Tito Boy[^<]{0,40}"
Tito Boy by Chef Bong Sagmit
Pavilion 10, Berthaphil Clark Center
```

Token: `TitoBoy`. TitleCase with the space removed.

### Step 3: The photo match

The dish photo is the giveaway. Searching the Maps gallery of the nearby Original Pares branch returns the same table, the same bowls and the same bag at the edge of the frame. Token: `OriginalPares`. Brand only, the branch qualifier is dropped.

### Step 4: The token style

The rejections taught the format faster than any hint did. Slots are separated by underscores, acronyms and brands keep their capitals, regular words are TitleCased with the spaces removed, branch qualifiers are dropped and the whole thing is ASCII only.

```console
(zham㉿kali)-[/media/sf_downloads]
$ for c in "rootcon20_titoboy_originalpares" "ROOTCON20_TitoBoy_OriginalPares_" "ROOTCON20_TitoBoy_OriginalPares"; do
    printf '%-42s -> ' "$c"
    curl -s -X POST https://raijin-ctf-2026.online/api/v1/challenges/attempt \
      -H 'Content-Type: application/json' \
      -d "{\"challenge_id\":137,\"submission\":\"RAIJIN{$c}\"}" | head -c 90; echo
done
rootcon20_titoboy_originalpares            -> {"success": false, "data": {"status": "incorrect"}}
ROOTCON20_TitoBoy_OriginalPares_           -> {"success": false, "data": {"status": "incorrect"}}
ROOTCON20_TitoBoy_OriginalPares            -> {"success": true, "data": {"status": "correct"}}
```

![The solve evidence: the original Pares Clark plate against the map photos, and the TITO BOY first restaurant](../../site/assets/gutom-mode-1.jpg)

*The solve evidence: the original Pares Clark plate against the map photos, and the TITO BOY first restaurant*

## Flag

```
RAIJIN{ROOTCON20_TitoBoy_OriginalPares}
```

## Lessons Learned

- A photo challenge is an identification problem, and the name in the flag is a clue chain, not a caption.

- Match on the props in the frame, not only on the dish. The red and black bag and the two calamansi did the identifying.

- Rejection messages are a format oracle. Three tries told me the case and the punctuation rules that no hint had spelled out.

- Check the geography after the answer. Both restaurants are in the same complex, which is what the challenge title implies.

- The full exploit script is not reproduced here, the commands above are the path that produced the flag.

## References

- ROOTCON 20 official schedule, rootcon.ph

- Google Maps listings for Tito Boy by Chef Bong Sagmit and The Original Pares Clark

- Michelin Guide, Bib Gourmand selection for Tito Boy

---
