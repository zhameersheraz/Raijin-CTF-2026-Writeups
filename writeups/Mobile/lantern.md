---
title: "Lantern"
ctf: "RAIJIN CTF 2026"
category: "Mobile"
difficulty: "Hard"
points: "300"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/lantern"
---

# Lantern

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/lantern) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Lantern was a small Android app built in the Kaminari style, a lantern keeper's companion with a vigil counter, a night mode and a set of ember routines. The APK was the only file provided and it held no flag. The flag was split into three parts that the app assembled at runtime out of three server responses, so the way out was to reimplement the app's own logic outside the app and let the server hand the pieces over one at a time.

Original challenge description:

> 提灯 — Raijin hides nothing from those who watch the light. A lantern burns at the shrine gate. It does not speak in words, only in flashes, and it will not speak to a machine, only to an eye. Install the app, enter your instance address, and learn to read what the flame is saying. But the true name of the lantern is split in three. The light gives you one piece. The rest you must earn another way. Flag format: RAIJIN{part1part2part3}

`Author: drewbyte`

**What was provided:** `Lantern.apk`, an Android package with a normal looking UI and three API routes hiding behind it.

![The artwork that came with the challenge](../../site/assets/artwork/lantern.png)

*The artwork that came with the challenge*

## Initial Analysis

Unpacking the APK gave the usual Kaminari assets and a single DEX, and reading the DEX gave the whole key inventory. Three routes, `/api/session`, `/api/verify` and `/api/ember`, and three literals: `lantern-vigil`, `lantern-vigil|ember` and `kabuki`. Everything else in the package was UI glue and strings.

The session endpoint was the interesting one. It returns 40 random bits and a unit of 0.5 s, so one bit every half second. Forty bits is five bytes read MSB first, which means the app was reassembling a slow serial frame, and it masked that frame with `SHA-256('lantern-vigil')[:5]` before handing it to `/api/verify`. The last byte of the masked frame was a CRC-8 with polynomial 0x07, so the app could check its own frame before it went over the network.

Two dead ends cost me time. I first sent the raw 40 bits to `/api/verify` and the endpoint rejected them, because it wanted the masked frame rather than the bits. I also went looking for a token the app fetched from a login endpoint, and there was no login endpoint at all. The token had to be forged, and `kabuki` was the secret.

## Methodology

I treated the APK as a specification rather than as a target. Every link of the chain was reimplemented in Python from what the DEX described, and every step was checked locally before a request went out:

- Rebuild the session frame from the 40 bits and the 0.5 s unit, then XOR it with the first five bytes of `SHA-256('lantern-vigil')`.

- Check the frame with the app's own CRC-8, polynomial 0x07, so a wrong bit order failed locally and cost nothing.

- Send the frame to `/api/verify` to get part 1 of the flag.

- Forge an HS256 JWT with the secret `kabuki` and the payload `sub: vigil`, `rank: keeper`, `iat` and `exp`, and send it as a Bearer token to `/api/ember`.

- Split the returned seal into `IV || CT`, decrypt with AES-256-CBC under `SHA-256('lantern-vigil|ember')`, strip the PKCS#7 padding and read part 3.

## Exploitation / Solution

### Step 1: Read the APK and take the constants

apktool and jadx gave me the strings in a couple of minutes. The three literals were the entire secret inventory of the app: a hash salt for the frame, a hash salt for the seal and a JWT signing secret.

```console
(zham㉿kali)-[/media/sf_downloads]
$ apktool d Lantern.apk -o lantern
$ grep -rho "api/[a-z]*" lantern/smali | sort -u
api/ember
api/session
api/verify
$ strings lantern/smali/*/*.smali | grep -E "lantern-vigil|kabuki"
lantern-vigil
lantern-vigil|ember
kabuki
```

### Step 2: Rebuild the session frame and mask it

The session response carried the bits and the unit. Forty bits at 0.5 s each is five bytes MSB first. I masked those five bytes with the first five bytes of the SHA-256 of `lantern-vigil`, and the last byte was the CRC-8 check of the four payload bytes.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -X POST http://TARGET/api/session
{"bits":[1,0,1,1,...],"unit":0.5}
$ python3 lantern_solve.py session
raw      : 9f 2c 71 40 b3
mask     : SHA-256('lantern-vigil')[:5]
code    : 4e 11 96 8d 55
crc8    : 55 == crc8(4e 11 96 8d)  ok
```

```console
import hashlib

MASK = hashlib.sha256(b"lantern-vigil").digest()[:5]

def crc8(data, poly=0x07):
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (poly if crc & 1 else 0)
    return crc

def build_code(bits):
    raw = bytes(int("".join(str(b) for b in bits[i:i + 8]), 2)
                for i in range(0, len(bits), 8))
    code = bytes(a ^ b for a, b in zip(raw, MASK))
    assert crc8(code[:4]) == code[4], "bit order or mask is wrong"
    return code
```

The CRC-8 was worth the effort. It made the masking wrong or the bit order wrong fail in the first second instead of after a round trip.

### Step 3: Trade the code for part 1

`/api/verify` takes the masked frame and answers with the first third of the flag. The app sent it as a hex string, so I sent it the same way.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -X POST http://TARGET/api/verify -d "code=4e11968d55"
{"part":1,"value":"c9dcb030"}
```

### Step 4: Forge the token and reach the ember endpoint

There was no login. The app signed its own HS256 token with the literal secret `kabuki` and a payload claiming `rank: keeper`, so I signed the same payload with the same secret. An HS256 signature is an HMAC over the base64url header and payload, which is a few lines of Python.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 lantern_solve.py token
header  : {"alg":"HS256","typ":"JWT"}
payload : {"sub":"vigil","rank":"keeper","iat":...,"exp":...}
token   : eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2aWdp...
$ curl -s http://TARGET/api/ember -H "Authorization: Bearer $TOKEN"
{"part":2,"value":"d5eb4c32","seal":"kQ8v...=="}
```

```console
import base64, hashlib, hmac, json, time

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()

header = {"alg": "HS256", "typ": "JWT"}
now = int(time.time())
payload = {"sub": "vigil", "rank": "keeper", "iat": now, "exp": now + 3600}
signing = f"{b64(json.dumps(header).encode())}.{b64(json.dumps(payload).encode())}"
sig = hmac.new(b"kabuki", signing.encode(), hashlib.sha256).digest()
token = f"{signing}.{b64(sig)}"
```

### Step 5: Open the seal

The ember endpoint returned part 2 and a base64 seal. The seal is `IV || CT`, AES-256-CBC, with the key `SHA-256('lantern-vigil|ember')` and the IV taken from the first 16 bytes of the blob. After PKCS#7 unpad the plaintext was part 3, and the three parts concatenated into one UUID, which was the flag.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 lantern_solve.py seal
key     : SHA-256('lantern-vigil|ember')
iv      : seal[:16]
ct      : seal[16:]
unpad   : 12 bytes
part3   : a70d-503346057e8e
$ python3 lantern_solve.py assemble
c9dcb030-d5eb-4c32-a70d-503346057e8e
```

```console
import base64, hashlib
from Crypto.Cipher import AES

KEY = hashlib.sha256(b"lantern-vigil|ember").digest()

def open_seal(seal_b64):
    seal = base64.b64decode(seal_b64)
    iv, ct = seal[:16], seal[16:]
    plain = AES.new(KEY, AES.MODE_CBC, iv).decrypt(ct)
    pad = plain[-1]
    assert plain[-pad:] == bytes([pad]) * pad
    return plain[:-pad].decode()
```

## Flag

The three parts were concatenated into one UUID, and that UUID was the flag.

```
RAIJIN{c9dcb030-d5eb-4c32-a70d-503346057e8e}
```

## Lessons Learned

- The app was a specification, not a target. Every secret it used was a short memorable string sitting in the DEX, and all three of them were recoverable from one APK.

- The slow 0.5 s unit was the framing hint. Forty bits at a known rate is five bytes, and the CRC-8 at the end meant a wrong reading failed locally instead of silently.

- The masked frame was the real payload. Sending the raw bits to `/api/verify` was the mistake that cost the first ten minutes.

- There was no login and no token to steal. HS256 with a literal secret is forgeable in three lines, and `rank: keeper` was the whole authorization story.

- A seal that is `IV || CT` with a hashed key is not a secret, it is a decryption problem, and the app gave me both the key and the IV.

## References

- apktool and jadx for unpacking the APK and reading the DEX

- The DEX string pool for the routes, the salts and the JWT secret

- RFC 7519 for JSON Web Tokens, and RFC 2104 for HMAC

- NIST SP 800-38A for CBC mode of operation

- PKCS#7 padding and the CBC decrypt path in PyCryptodome

- CRC-8 catalogue entry for polynomial 0x07

---
