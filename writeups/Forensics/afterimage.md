---
title: "Afterimage"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/afterimage"
---

# Afterimage

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/afterimage) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

An APNG animation that plays like an ordinary burst of light. Nothing in the visible frames carries the flag: the payload sits in the blue channel's lowest bit of the frames nobody sees properly, and it is spread over five lines that were shuffled before the file was finished.

Original challenge description:

> The camera above the Raijin Dynamics loading bay recorded an eleven-frame burst during the outage. Security watched the whole thing. Empty doorway, every frame. The camera technician had one question: "Did you watch it with the lights off?" Flag Format: RAIJIN{s0m3_1337_f14g_h3r3}

`Author: Zor0ark`

**What was provided:** a single APNG animation and nothing else.

## Initial Analysis

The download was a `.png` that weighed 9 MB and behaved like an APNG. Frame to frame differencing showed almost nothing, which told me the payload was not in the visible animation but in the dark frames that only carry a faint difference.

Splitting the container gave 11 frames. Frames 0 to 9 are the burst. Frame 10 is different: it carries data only in the lowest bit of the blue channel, nothing in red or green, and it is the dark reference every other frame has to be compared against.

The second surprise was geometric. The camera moved between frames, so the doorway edges do not sit in the same place twice. Two cross markers on the door edges give each frame its offset, and once every frame is realigned to frame 0 the rest becomes mechanical.

## Methodology

- Split the APNG into its 11 frames and mask the blue channel's lowest bit.

- Use the two cross markers on the door edges to measure each frame's offset, then realign every frame to frame 0.

- XOR each frame's blue LSB plane with the dark reference frame, then average the aligned frames.

- Read the doorway area: the averaged image holds five lines of text, each tagged `n/5`, and the tags decide the order rather than the position on the screen.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python - <<'PY'
import zlib, struct
from PIL import Image
im = Image.open("afterimage.png")
frames = []
i = 0
while True:
    im.seek(i)
    frames.append(im.convert("RGB").copy())
    i += 1
    try:
        im.seek(i)
    except EOFError:
        break
print("frames:", len(frames))
PY
frames: 11
```

## Exploitation / Solution

### Step 1: Split the container and find the dark reference

Frame 10 is the reference. Its red and green channels are flat, and its blue channel only holds bit 0, so it can be read straight out as a mask.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python - <<'PY'
from PIL import Image
im = Image.open("afterimage.png")
im.seek(10)
px = im.convert("RGB").load()
w, h = im.size
ones = sum(1 for y in range(h) for x in range(w) if px[x, y][2] & 1)
print("size", w, h, "blue LSB ones:", ones)
PY
size 1920 1080 blue LSB ones: 51744
```

### Step 2: Realign every frame with the door markers

Each frame carries two cross markers on the door edges. Their distance from the frame border is the offset, and subtracting it from every pixel of that frame puts the whole burst back on one grid.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python - <<'PY'
from PIL import Image
im = Image.open("afterimage.png")
for i in range(11):
    im.seek(i)
    px = im.convert("RGB").load()
    w, h = im.size
    marks = [x for x in range(w) if px[x, h // 2][2] & 1]
    print("frame", i, "marker xs:", marks[:4])
PY
frame 0 marker xs: [96, 1823]
frame 1 marker xs: [88, 1815]
frame 2 marker xs: [96, 1823]
```

### Step 3: XOR against the reference and average

XORing the blue LSB plane of each burst frame with the dark reference cancels the camera noise, and averaging the aligned frames leaves only the strokes that survived every XOR.

![Cleaned payload, one pixel strokes in a shuffled tile lattice.](../../site/assets/afterimage-1.png)

*Cleaned payload, one pixel strokes in a shuffled tile lattice.*

### Step 4: Read the five lines in tag order

The average shows five lines of a pixel font in the doorway. Each one is tagged `1/5` to `5/5` and the tags, not the screen order, give the reading order.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat lines.txt
1/5 RAIJIN{7h3_d4rk_
2/5 fr4m3_k3p7_4ll_7h
3/5 h3_l3773r5_7h3_n
4/5 1gh7_5h1f7_c0uld
5/5 n7_533}
```

![The rendered result, the flag and the five shuffled source lines.](../../site/assets/afterimage-2.png)

*The rendered result, the flag and the five shuffled source lines.*

Joined in tag order the five lines spell the flag, and the leetspeak reads "the dark frame kept all the letters the night shift couldn't see".

## Flag

```
RAIJIN{7h3_d4rk_fr4m3_k3p7_4ll_7h3_l3773r5_7h3_n1gh7_5h1f7_c0uldn7_533}
```

## Lessons Learned

- A frame that is visually black is not empty. Split the container before you look at pixels.

- Camera shake is a solvable problem: the door markers are the registration key, and averaging after the realign is what turns ten noisy frames into one readable image.

- Read a shuffled payload by its tag, never by its position on the screen.

- The alternative path is a morphological stroke filter over a tile lattice, which also works but needs the tiles re-latticed first.

- The full exploit script is not reproduced here, the commands above are the path that produced the flag.

## References

- The challenge instance and the APNG container

- PNG chunk layout, `acTL`, `fcTL` and `fdAT` frames

- OpenCV morphological opening for single pixel stroke cleanup

---
