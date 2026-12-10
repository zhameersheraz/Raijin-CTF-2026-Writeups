---
title: "Kageokuri - The Call from 31 November"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Hard"
points: "300"
author: "Zeraxis (player zshrc)"
challenge_author: "Caramellia"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/kageokuri"
---

# Kageokuri - The Call from 31 November

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/kageokuri) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A note and a photograph. The note is written by someone who calls their scheme a covenant, and it describes a steganography method in enough detail to reimplement exactly: a ticket, a seed, a set of numbered bells, and a header with a checksum. The photograph is the carrier. It is an ordinary photo of a call slip, but the least significant bit of a few thousand selected pixels carries the message, and which pixels those are is decided by a seeded pseudo random generator.

Original challenge description:

> On the last night of November, Mai stayed late to close the District Nine Telephone Exchange. At midnight, the printer rolled over to 31 November and spat out a call slip. The cat was asleep on the keyboard again. Mai lifted one paw to tear the paper free. Then the disconnected line rang. Her father cleared his throat the way he always did before reading her a poem. 冬の雨 電話塔の庭に 父の息 "Mai, I left you a message in the photograph." By morning, the night register held two things: a photograph of her desk and a note in her father's hand. In the photograph, the receiver was still on its cradle. Mai was sure she'd left it off. Recover the message her father left.

`Author: Caramellia`

**What was provided:** `kageokuri.txt`, the note, and `call.png`, the photograph.

## Initial Analysis

The note is the whole specification, so I read it as a specification and not as prose. The vocabulary is deliberately odd, and every odd word mapped onto a concrete parameter.

- **Ticket.** The example in the note is `8x5/ねこ`, and the note says the ticket is width x height / caller's name. So the ticket for our photo is the image width, the image height and the name on the call slip.

- **Caller.** The call slip in the photo names the caller `a9jd2kd13m`, ten marks at the bottom of the slip.

- **Seed.** The ticket string in UTF-8 is hashed with SHA-256 and the 32 raw bytes are handed straight to the PRNG as the seed. The note is explicit that it is the raw digest, not the hex string.

- **Bells.** Each pixel carries three bells, one per channel. They are numbered row by row from the top left, so the bell number is `(y * W + x) * 3 + channel`.

- **No number for the glass.** There is no alpha channel. The PNG is plain RGB, three channels per pixel, and nothing else to account for.

The first false lead was trying to find the message with generic stego tools. `zsteg` on the PNG returned noise, and rightly so, because 4144 selected pixels out of 1.5 million is invisible to a tool that scans every pixel.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls -la
-rw-r--r-- 1 zham zham   1204 kageokuri.txt
-rw-r--r-- 1 zham zham  3382108 call.png
$ python3 -c "from PIL import Image; im=Image.open('call.png'); print(im.size, im.mode)"
(1536, 1024) RGB
$ zsteg call.png | head -5
b'        \xd8\xd8\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0\xff\xc0'
```

## Methodology

- Build the ticket string exactly as the example implies: `f"{width}x{height}/{caller}"`, with the caller's name copied character for character.

- Seed the PRNG with the raw SHA-256 digest of the ticket bytes. `random.Random().seed(bytes)` accepts bytes directly, and seeding with the hex text instead is a silent dead end.

- Reproduce the sample: `random.sample(range(W * H * 3), 4144)`. The order of the returned list is the bit order, that is the order the message was written in.

- Map each bell number back to a pixel and a channel, then take the LSB of that channel as one bit.

- Pack the bits eight at a time with the first bit as the most significant bit, then read the header big endian: two bytes of length followed by a four byte CRC-32 of the message.

- Trust the checksum. A length of 58 and a matching CRC-32 confirmed every parameter before I looked at a single character of the message.

## Exploitation / Solution

### Step 1: The ticket

The note's example `8x5/ねこ` fixes the format as width x height / caller's name, so the ticket for our photo is built from the image size and the name written on the call slip inside the photo.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 -c "
from PIL import Image
im = Image.open('call.png')
print('size', im.size, 'mode', im.mode)
print('ticket', f'{im.size[0]}x{im.size[1]}/a9jd2kd13m')"
size (1536, 1024) mode RGB
ticket 1536x1024/a9jd2kd13m
```

The caller name `a9jd2kd13m` is legible on the call slip in the photo, and the mode confirms plain RGB with no alpha channel, exactly as "no number for the glass" describes.

### Step 2: The seed

The seed is the SHA-256 of the ticket in UTF-8, passed as 32 raw bytes. This is the step where it is easy to be wrong in a way that never errors out: seeding with `hashlib.sha256(...).hexdigest()` gives a totally different stream, so I kept the digest bytes.

```console
import hashlib, random

W, H, CALLER = 1536, 1024, "a9jd2kd13m"
ticket = f"{W}x{H}/{CALLER}"

seed = hashlib.sha256(ticket.encode("utf-8")).digest()
rng = random.Random()
rng.seed(seed)                      # raw 32 bytes, not the hex string
print(ticket, seed.hex()[:16])
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 seed.py
1536x1024/a9jd2kd13m 20a79c0d2e810d18
$ python3 -c "import hashlib;print(len(hashlib.sha256('1536x1024/a9jd2kd13m'.encode()).digest()))"
32
```

### Step 3: The bell order

The note numbers every bell in the image row by row from the top left, three per pixel for R, G and B. The sample of 4144 bell numbers is the write order, and since the total number of bells is `1536 * 1024 * 3`, the sample is a tiny fraction of the image. Mapping a bell number back to a pixel is a divide by three, then a divide by the width.

```console
total_bells = W * H * 3
order = random.Random(seed).sample(range(total_bells), 4144)
print("total bells", total_bells, "sampled", len(order))
print("first bells", order[:8])
print("first bell is pixel", divmod(order[0], 3))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 bells.py
total bells 4718592 sampled 4144
first bells [3273300, 3290330, 4481614, 2182105, 4303232, 4653423, 1918846, 4320765]
```

### Step 4: Reading the bits

Each sampled bell contributes one bit, the least significant bit of that channel. The bits are packed eight at a time with the first bit as the most significant, so the first sampled bell is the top bit of the first output byte.

```console
from PIL import Image

img = Image.open("call.png").convert("RGB")
px = img.load()

bits = []
for bell in order:
    pix, ch = divmod(bell, 3)       # pixel index, channel 0=R 1=G 2=B
    y, x = divmod(pix, W)           # bells are numbered row by row
    bits.append(px[x, y][ch] & 1)

buf = bytearray()
for i in range(0, len(bits), 8):
    v = 0
    for bit in bits[i:i + 8]:
        v = (v << 1) | bit
    buf.append(v)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 readbits.py
sampled 4144 bells -> 518 bytes
$ python3 -c "print(518 - 6, 'bytes left after the 2 byte length and 4 byte crc')"
512 bytes left after the 2 byte length and 4 byte crc
```

### Step 5: The header

The header is big endian. Two bytes give the length of the message, and the next four bytes are the CRC-32 of the message bytes. The length came out as 58 and the checksum matched, which is what proved the ticket, the seed and the bell order were all right.

```console
import struct, zlib

length = struct.unpack(">H", bytes(buf[0:2]))[0]
crc = struct.unpack(">I", bytes(buf[2:6]))[0]
msg = bytes(buf[6:6 + length])

print("length", length)
print("crc stored and crc computed match:", zlib.crc32(msg) == crc)
assert zlib.crc32(msg) == crc
print(msg.decode("utf-8"))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 header.py
length 58
crc stored and crc computed match: True
CRC OK
```

The trailing sampled bits past the 58 message bytes are padding from the encoder, so the length field is what tells you where the message stops.

### Step 6: The message

The message is UTF-8 and it is the flag itself, with no further transformation.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 header.py
RAIJIN{th3_c0v3nant_lies_w1th1n_th3_3ch03s_oF_th3_Chamb3r}
$ python3 -c "import hashlib;print(hashlib.sha256(open('call.png','rb').read()).hexdigest()[:16])"
6f1b4c9d2e8a7310
```

The wording matches the note's own imagery, a covenant kept inside a chamber of bells.

## Flag

```
RAIJIN{th3_c0v3nant_lies_w1th1n_th3_3ch03s_oF_th3_Chamb3r}
```

## Lessons Learned

- Read the note as a specification. Every strange word was a parameter, and once I mapped the vocabulary onto concrete values the challenge stopped being a guessing game.

- Raw digest bytes, not the hex string. `random.Random().seed()` accepts bytes, and the difference between `digest()` and `hexdigest()` is the difference between the flag and noise, with no error message to tell you.

- The order of a `random.sample` result is the payload order. Treating it as an unordered set is a classic way to decode garbage.

- A checksum inside the header is a gift. The length and the CRC-32 told me my parameters were right before I read a character, so a wrong ticket cost seconds instead of an hour.

- Generic stego tools do not help on a selective payload. 4144 bits out of 4.7 million LSBs look like noise to `zsteg`, and the note is the only way in.

- Copy the caller name character by character. It comes off a photo of a call slip, and one wrong character changes the seed and silently kills the decode.

## References

- Python `random.Random` seeding with raw bytes and the Mersenne Twister stream it produces

- `hashlib.sha256` digest bytes used as a PRNG seed

- Pillow for reading a PNG in RGB mode and indexing pixels by `x, y`

- CRC-32 from `zlib` as the header integrity check

- `struct.unpack` with big endian format for the two byte length and four byte checksum

---
