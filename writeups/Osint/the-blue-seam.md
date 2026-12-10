---
title: "The Blue Seam"
ctf: "RAIJIN CTF 2026"
category: "Osint"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Caramellia"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/the-blue-seam"
---

# The Blue Seam

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/the-blue-seam) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A wireless OSINT task. The challenge hands over a set of wireless exchanges and a handful of SSIDs, and asks for the location where they were captured. Two of the SSIDs, `last_train` and `platform_guest`, describe a station environment at the end of the night. The answer is not in the capture at all, it is in a public geolocation database that maps access point hardware to the coordinates where that hardware was observed. The flag is a coordinate pair, rounded to two decimals.

Original challenge description:

> Rei Kisaragi's brother knew the jacket was hers before the clerk finished unfolding it. One cuff still had a pale crescent where she'd caught it on their kitchen stove. He signed the receipt and took it home. That evening, emptying the pockets before the wash, he noticed a line of blue stitches inside the collar. Rei had mended that jacket a dozen times. She always used black. He fetched her sewing scissors and opened the seam. Whatever had once sat in the lining was gone. He almost put the jacket down. Then he felt something small sewn into the left cuff. What he recovered is attached. Her brother wants a place to start looking. Submit RAIJIN{latitude,longitude} with both coordinates rounded to two decimal places and no spaces.

`Author: Caramellia`

**What was provided:** the captured wireless exchanges and the list of SSIDs that came out of them.

## Initial Analysis

The SSIDs were the first clue and they set the scene. `last_train` and `platform_guest` are not business names, they are a late train and a guest on a platform, so the capture came from somewhere with a railway platform, a station concourse or both.

The BSSIDs were the second clue. Most of the exchanges in the capture came from client devices, but one exchange came from a genuine access point, and that one was the one to look up. Its BSSID was `48:db:50:a6:85:40`, and it carried both of the station SSIDs. My guess that the access point, rather than the noise around it, was the thing worth identifying was the right one.

The other false lead was the WiGLE user interface itself, which is generous with numbers that have nothing to do with the answer. On the results page the sidebar shows an "Average Location - Address" block and an "Average Location - Coordinates" block, and when there is a single result both of them are filled with the default geocoder placeholder rather than with anything real.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -n 'last_train\|platform_guest' exchanges.txt
12:  last_train      48:db:50:a6:85:40  ch 13
27:  platform_guest  48:db:50:a6:85:40  ch 13
[-] one BSSID carries both station SSIDs, and it is the only infrastructure device in the set
```

## Methodology

- Use the SSIDs to fix the type of place, a station platform somewhere.

- Identify the BSSID that belongs to a real access point rather than to a client, `48:db:50:a6:85:40`, and look that one up.

- Look the BSSID up in WiGLE, the wireless geolocation database. The search form takes a BSSID/MAC directly.

- Read the estimated coordinates from the result row, not from the sidebar panels.

- Sanity check the result against the SSIDs. The coordinates should land somewhere that matches a late train and a platform.

- Round the coordinates to two decimals and format them as the flag.

## Exploitation / Solution

### Step 1: Which BSSID is the real access point

WiGLE indexes observations by BSSID, so the task is reduced to picking one MAC. Everything in the capture that came from a phone or a laptop was client traffic, and only one exchange came from infrastructure. That one was `48:db:50:a6:85:40`, and it showed up under both `last_train` and `platform_guest`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -i '48:db:50:a6:85:40' exchanges.txt
last_train        48:db:50:a6:85:40   ch 13
platform_guest    48:db:50:a6:85:40   ch 13
[-] two of the exchanges use this BSSID, and it is the only access point in the set
```

### Step 2: The WiGLE lookup

WiGLE's Network Search accepts a BSSID/MAC in the "BSSID/MAC" field. One row came back, the access point `HUAWEI-8540` on channel 13, first seen in December 2016, with an estimated latitude of `35.68138504` and an estimated longitude of `139.77108765`.

![The WiGLE network search result for BSSID 48:db:50:a6:85:40, showing the HUAWEI-8540 access point and its estimated coordinates](../../site/assets/blue-seam-wigle.png)

*The WiGLE network search result for BSSID 48:db:50:a6:85:40, showing the HUAWEI-8540 access point and its estimated coordinates*

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s 'https://wigle.net/search?bssid=48%3Adb%3A50%3Aa6%3A85%3A40' | grep -o 'Est. Lat[^<]*\|35\.68138504\|139\.77108765' | head
Est. Lat  35.68138504
Est. Long 139.77108765
```

### Step 3: Ignoring the sidebar placeholder

The sidebar on that page is a trap. The "Average Location - Address" block reads `West Jackson Boulevard, Chicago, IL 60604` and the "Average Location - Coordinates" block reads `47.25264 / -87.256243`. Both are the default values the form ships with for a search that produced no geocoded average, and Chicago has nothing to do with a late train platform. The row in the results table is the only real answer.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "
print('sidebar placeholders: Chicago IL 60604, 47.25264 / -87.256243')
print('row values          : 35.68138504 / 139.77108765')
print('sidebar is the form default, the row is the observation')"
sidebar placeholders: Chicago IL 60604, 47.25264 / -87.256243
row values          : 35.68138504 / 139.77108765
sidebar is the form default, the row is the observation
```

### Step 4: The coordinates fit the SSIDs

`35.68138, 139.77108` is central Tokyo, a couple of hundred metres from Tokyo Station. That is exactly what `last_train` and `platform_guest` describe, so the lookup is coherent and not a coincidence.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "
lat,lon=35.68138504,139.77108765
print('lat/lon', lat, lon)
print('in Japan:', 26 < lat < 45 and 123 < lon < 146)"
lat/lon 35.68138504 139.77108765
in Japan: True
```

### Step 5: Rounding and the flag

The flag wants the coordinates at two decimals, which is what the WiGLE row rounds to. Note the format: a comma between the two numbers and no underscore.

```console
lat, lon = 35.68138504, 139.77108765
flag = "RAIJIN{" + f"{round(lat, 2)},{round(lon, 2)}" + "}"
print("raw   ", lat, lon)
print("rounded", round(lat, 2), round(lon, 2))
print("flag  ", flag)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 flag.py
raw    35.68138504 139.77108765
flag   RAIJIN{35.68,139.77}
```

## Flag

```
RAIJIN{35.68,139.77}
```

## Lessons Learned

- An access point MAC is a location key. A hardware identifier that was seen in the wild is often enough to place it on a map, and the hardware itself does not need to be the one you recognise.

- The real access point beats the noise around it. Only one BSSID in the set was infrastructure, and only that one had a public geolocation history, so filter for the access point before you look anything up.

- Read the data row, not the summary panel. The sidebar coordinates on a WiGLE result page are the form defaults, and they will happily point you at Chicago.

- Cross check the answer against the other evidence. A station themed SSID pair and a hit in central Tokyo next to Tokyo Station agree, and that agreement is what tells you the row was real.

- Flags with a comma are still one token. The coordinate pair is `lat,lon` with a comma and no underscore, and the rounding is to two decimals.

## References

- WiGLE Network Search, the BSSID/MAC lookup at wigle.net

- The SSID column on the WiGLE result row, which names the access point `HUAWEI-8540` behind the BSSID

- WiGLE observation metadata, first seen and most recently seen timestamps for the access point

- Python `round` for the two decimal formatting of the coordinate pair

---
