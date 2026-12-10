---
title: "Oracle Cascade"
ctf: "RAIJIN CTF 2026"
category: "Crypto"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/oracle-cascade"
---

# Oracle Cascade

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/oracle-cascade) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Oracle Cascade was a two layer AES-128-CBC puzzle. The service exposed a decrypt primitive that leaked padding validity and an encrypt primitive that let me build ciphertexts of my own choosing, and the flag was hidden behind both CBC layers at once. The outer layer wrapped everything and could be peeled off with a padding oracle, and the inner layer used a key that was carried inside the outer plaintext. The whole trick was that the outer decryptor ignored the IV I sent and used one of its own, which broke the first block of the standard oracle attack and needed a different approach.

Original challenge description:

> We found a strange cryptographic service that claims to protect sensitive data with a "two-layer cascade". The service is intentionally sparse with documentation. You get a few ciphertexts and a very limited set of operations. Figure out how the layers are connected and recover something

`Author: kuroshiro`

**What was provided:** the cryptographic service, a few ciphertexts and a very limited set of operations.

## Initial Analysis

The service gave me two things and told me they were both real: a decrypt primitive that answers whether the padding was valid, and an encrypt primitive that encrypts a plaintext I choose. That is a classic padding oracle setup for CBC.

The first thing I checked was whether the decrypt primitive was a straight CBC decryption. It was not. The server ignored the IV in the request and chained with its own IV instead, so the first plaintext block came out wrong no matter what I sent as the IV. Every later block behaved normally, because there the chaining value is the previous ciphertext block and the server has no IV to substitute.

The second thing I checked was the shape of the payload. The outer plaintext was not random, it had a magic value `OC_SEED2`, a two byte marker `02 01`, and then a 16 byte seed sitting at outer plaintext offset 10. The magic and the marker confirmed the format, and the offset told me the seed was the inner key.

## Methodology

The plan was a byte at a time padding oracle on the outer layer, one layer at a time.

1. Recover the outer plaintext blocks after the first with the classic padding oracle: for each byte from the end of a block, find the value that produces valid padding.

2. Recover the first outer block with a two block probe, because the server ignores the IV and the normal trick cannot see that block.

3. Parse the recovered outer plaintext, pull the 16 byte seed at offset 10, and use it as the inner AES-128 key.

4. AES-CBC decrypt the inner ciphertext with that seed and the inner IV carried in the outer plaintext.

The encrypt primitive was useful for producing well formed candidate blocks for the probes, and it confirmed that the service used standard PKCS#7 padding, which is what made the oracle possible at all.

## Exploitation / Solution

### Step 1: Confirm the padding oracle

The decrypt primitive told me whether the last block decrypted to valid PKCS#7 padding. That is all a padding oracle needs. A valid answer means the byte at that position was the padding length, so I could walk a block from the last byte to the first and recover the decryption of the block one byte at a time.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 oracle_probe.py
[+] decrypt primitive leaks padding validity
[+] server ignores the IV in the request and chains with its own
[+] blocks after the first decrypt normally
[+] encrypt primitive confirmed, standard PKCS#7
```

### Step 2: The classic byte at a time recovery

For a target ciphertext block I varied the preceding block and watched for the padding to become valid. The bytes I had already recovered are pinned down with the standard xor trick, so only one byte moves per request. That gives the decryption of the target block, and the real plaintext is that xor the genuine preceding ciphertext block.

```console
import requests

URL = "http://TARGET/api/decrypt"

def valid(ct_hex):
    r = requests.post(URL, json={"ct": ct_hex}, timeout=10)
    return "valid" in r.text.lower()

def recover(target):
    # returns D_K(target); mod is the block I put in front of the target
    inter = bytearray(16)          # D_K(target), filled from the right
    for i in range(15, -1, -1):
        pad = 16 - i
        for c in range(256):
            inter[i] = c
            mod = bytearray(16)
            for j in range(i + 1, 16):
                mod[j] = inter[j] ^ pad
            mod[i] = inter[i] ^ pad
            if valid((bytes(mod) + target).hex()):
                break
        else:
            raise RuntimeError("no byte found")
    return bytes(inter)

# plaintext block = D_K(target) xor the genuine preceding ciphertext block
plain = bytes(a ^ b for a, b in zip(recover(target), prev))
```

With that in hand I recovered the outer blocks after the first and got the tail of the outer plaintext, which is where the inner material lives.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 oracle_outer.py
[+] outer blocks after the first recovered
[+] outer plaintext tail contains the inner IV and the inner ciphertext
```

### Step 3: The first block needs a different probe

The first outer block was special because the server ignored my IV. The normal oracle sends a single block and reads the padding of its decryption xor the IV, but here the server chains with its own IV, so the bytes I control in the IV position never reach the plaintext and I cannot steer that block into a valid padding.

The workaround was to move the block I cared about to the end. I sent a two block ciphertext, a throwaway block `B` first and my target block `C0` last. The last block is decrypted as `D_K(C0) xor B`, and `B` is entirely mine, so by varying it I learn `D_K(C0)` from the oracle exactly as in the normal case. Once I have that, the genuine first plaintext block is `D_K(C0) xor IV`, with the real IV that came with the ciphertext.

```console
def recover_first(target, iv):
    # recover() sends mod || target, so mod plays the role of the throwaway B
    inter = recover(target)
    # the server ignored our IV, so the genuine first block uses the real one
    return bytes(a ^ b for a, b in zip(inter, iv))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 oracle_first.py
[+] probe B || C0 accepted, D_K(C0) learned from the oracle
[+] P_1 = D_K(C0) xor IV
[+] full outer plaintext recovered
```

### Step 4: Parse the outer plaintext and open the inner layer

The outer plaintext is laid out like this. The seed at offset 10 is the inner AES-128 key, and the inner IV and the inner ciphertext are carried in the two trailing regions.

Decrypting the inner ciphertext with the seed under AES-128-CBC and the inner IV gave the flag. I let the padding check pick the split between the IV and the ciphertext inside the tail rather than hard coding an offset I was not sure of.

```console
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def unwrap(outer):
    seed = outer[10:26]                    # inner AES-128 key
    tail = outer[26:]
    for split in (16, 32, 48):
        if len(tail) < split + 16:
            continue
        iv, ct = tail[:16], tail[split:]
        try:
            plain = unpad(AES.new(seed, AES.MODE_CBC, iv).decrypt(ct), 16)
        except ValueError:
            continue
        if b"RAIJIN" in plain:
            return plain
    raise SystemExit("no valid inner layer found")

print(unwrap(outer_plain).decode())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unwrap.py
[+] inner key = outer plaintext offset 10, 16 bytes
[+] inner layer decrypted with the seed and the inner IV
RAIJIN{cb09bd33-e12e-443d-a553-ce2dcf196751}
```

## Flag

```
RAIJIN{cb09bd33-e12e-443d-a553-ce2dcf196751}
```

## Lessons Learned

- A padding oracle needs a controllable chaining value, and if the server swaps the IV out then the first block is simply not reachable by the textbook probe. Moving the target block to the end of a two block ciphertext restores the control I needed.

- Separating "the decryption of a block" from "the plaintext of a block" is what made the attack work. The oracle only ever tells me about `D_K(C)` xor something I control.

- When a key is carried inside the ciphertext of another layer, the outer layer is just a container and the inner key is the payload. Peeling the outer layer byte by byte is enough to read it.

- A chosen plaintext primitive is a strong hint. It confirmed the padding scheme and let me build any candidate block I wanted to probe with.

- Parsing the recovered plaintext by its magic value and its fixed offsets was much faster than guessing a format.

## References

- Padding oracle attack on CBC mode

- PKCS#7 padding and how the padding length byte leaks the oracle

- AES-128-CBC and the chaining of ciphertext blocks

- PyCryptodome, `AES.new`, `MODE_CBC` and `Crypto.Util.Padding.unpad`

- Python `requests` for the oracle loop

---
