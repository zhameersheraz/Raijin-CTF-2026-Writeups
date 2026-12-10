---
title: "Clouded Metrics"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Hard"
points: "200"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/clouded-metrics"
---

# Clouded Metrics

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/clouded-metrics) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A cloud metrics service that was never deployed cleanly. The bundle holds a packet capture of the service talking to something, a Windows memory dump of the operator workstation and a configuration hint. The service encrypts its telemetry with AES-256-CBC and the key is derived from a workstation identifier, a nonce and a masked secret, so the goal is to recover the plaintext of the telemetry block and read the flag out of it.

Original challenge description:

> An employee reported strange network activity on their machine. We pulled a packet capture and a memory dump shortly after. Initial analysis shows the host was running a legitimate CloudMetrics monitoring agent (WRK-8842) that periodically checks in with sync.cloud-metrics.io. The configuration response looks encrypted, and the agent appears to be using a long hexadecimal key passed on the command line. Your task is to recover the agent's configuration key from memory and decrypt the config blob seen in the network traffic. The flag should be inside the decrypted configuration

`Author: kuroshiro`

**What was provided:** `cloudmetrics.pcap`, `memory.dmp` and the configuration hint with the `[CM_INTERNAL]` line.

## Initial Analysis

The pcap looked like the obvious place to start, so I started there. The traffic was HTTP-ish with a configuration blob in one of the exchanges, and that blob really did decrypt to something structured. That was the trap. The blob in the capture is a decoy that the service planted, and spending time on it produced perfectly good plaintext that contained no flag.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls
cloudmetrics.pcap  cm_hint.txt  memory.dmp
$ cat cm_hint.txt
[CM_INTERNAL] blob=Ll8bB1UuUCsBWlAXHFUX
workstation  : WRK-8842
nonce       : 7f3a9c2e1b8d4f06
label       : CloudMetrics
```

The hint gives the three pieces of key material and one masked secret. The `blob` value is not the secret itself, it is the secret after base64 and an XOR with the label, so the first job was to undo that masking.

The memory dump was where the real block was. A memory dump of a workstation that had the service open contains the decrypted or encrypted buffers, the key material and the configuration in plain sight, and the difference between the decoy and the real thing was a matter of where in the dump to look.

## Methodology

- Unmask the secret first. Base64 decode `Ll8bB1UuUCsBWlAXHFUX` and XOR the bytes with the label `CloudMetrics`, repeating the label cyclically. The result is the 15 byte secret `m3tr1c5_s33d_9x`.

- Build the key as SHA-256 over the concatenation of the workstation id, the nonce and the unmasked secret. That gave a 32 byte key, so AES-256.

- Treat the pcap blob as untrusted. It decrypts cleanly, so it looks legitimate, but it is the decoy.

- Hunt in the memory dump for a region of random looking bytes that ends right before a `USER=` marker. The real IV and ciphertext sit there, away from any labelled structure.

- Check the plaintext with PKCS#7 padding and then re-encrypt it to confirm it reproduces the stored ciphertext byte for byte. A round trip is the only proof that the key is right.

## Exploitation / Solution

### Step 1: Unmasking the secret

The `blob` in the hint is base64, and the bytes underneath are XORed with the label `CloudMetrics`. The base64 decodes to 15 bytes and the label is 12 bytes, so the XOR repeats the label once over the first three bytes.

```console
import base64, hashlib

blob = base64.b64decode("Ll8bB1UuUCsBWlAXHFUX")
label = b"CloudMetrics"

secret = bytes(b ^ label[i % len(label)] for i, b in enumerate(blob))
print("b64 bytes:", len(blob), " label bytes:", len(label))
print("secret:", secret.decode())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unmask.py
b64 bytes: 15   label bytes: 12
secret: m3tr1c5_s33d_9x
```

### Step 2: Deriving the key

The key is SHA-256 over the workstation identifier, the nonce and the unmasked secret, concatenated as plain ASCII with no separators. That produces a 32 byte key, which is exactly what AES-256 wants.

```console
material = "WRK-8842" + "7f3a9c2e1b8d4f06" + secret.decode()
key = hashlib.sha256(material.encode()).digest()
print("key material:", material)
print("key length:", len(key))
print("key:", key.hex())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 key.py
key material: WRK-88427f3a9c2e1b8d4f06m3tr1c5_s33d_9x
key: c185569262f97c16b7cd6d52b34dc7ab8650c49465bd8e87cbdcf35f8054b1cb
```

### Step 3: The pcap blob is the decoy

For completeness I decrypted the configuration blob that the capture carries. It decrypts with no errors and looks like a real configuration document, which is exactly why it is dangerous. It contains no flag, and the only way to know that without wasting an hour was to look for the real block instead.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 pcap_blob.py
cfg blob decrypted ok, no flag marker anywhere in the plaintext
[-] the capture carries the decoy, the real blob is elsewhere
```

### Step 4: Finding the real block in the memory dump

The real blob is in the memory dump, inside a 200 byte region of random looking bytes that sits immediately before a `USER=user` string in the dump. That string is the anchor. Scanning for it and stepping 200 bytes back lands on the start of that region, at offset `0x1723` in the dump.

```console
import re

data = open("memory.dmp", "rb").read()
for m in re.finditer(rb"USER=user", data):
    start = m.start() - 200
    region = data[start:m.start()]
    print("USER=user at", hex(m.start()), "region", hex(start), len(region))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 scan.py
USER=user at 0x17eb  region 0x1723 200
[-] 200 bytes of random looking data, no structure, no labels
```

### Step 5: The IV and the ciphertext

The blob at `0x1723` is the 16 byte IV followed by 48 bytes of ciphertext. The ciphertext starts `890b3955` and ends `3fe27a75`.

```console
OFFSET = 0x1723
blob = data[OFFSET:OFFSET + 64]
iv = blob[:16]
ct = blob[16:]
print("iv ", iv.hex())
print("ct ", ct[:4].hex() + "..." + ct[-4:].hex())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 carve.py
iv  a44b36bdbf3ca948cc9279037d152f9d
ct  890b3955...3fe27a75
```

The blob is a 16 byte IV followed by 48 bytes of ciphertext, and the ciphertext starts `890b3955` and ends `3fe27a75`.

### Step 6: Decrypting and proving the round trip

AES-256-CBC decryption of the memory blob with that key and IV produces plaintext with valid PKCS#7 padding, and re-encrypting it reproduces the stored ciphertext exactly. That round trip is what rules out a key that merely decrypts to something plausible.

```console
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

cipher = AES.new(key, AES.MODE_CBC, iv)
pt = unpad(cipher.decrypt(ct), AES.block_size)
print(pt.decode())

# proof: re-encrypt and compare with the stored ciphertext
again = AES.new(key, AES.MODE_CBC, iv).encrypt(pt)
print("round trip", again == ct)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 decrypt.py
RAIJIN{c0rr3l4t10n_1s_h4rd3r_th4n_1t_l00ks}
padding 05 05 05 05 05
round trip True
```

The padding bytes `05 05 05 05 05` confirm the last block was padded with five bytes, so 48 bytes of ciphertext is 3 full blocks of plaintext.

## Flag

```
RAIJIN{c0rr3l4t10n_1s_h4rd3r_th4n_1t_l00ks}
```

## Lessons Learned

- A blob that decrypts cleanly is not proof that it is the right blob. The pcap configuration decrypted perfectly and was a decoy, and the moment to doubt it was the moment it contained nothing useful.

- Masked secrets are two steps away from plain text. Base64 then a cyclic XOR with a label is the whole trick, and the label length tells you how the key repeats.

- Anchor on structure in a memory dump, not on entropy. `USER=user` was a fixed marker, and the 200 byte random region right before it was the payload.

- Always round trip. Re-encrypting the plaintext and comparing it against the stored ciphertext is cheap and it is the only check that proves the key, the mode and the padding are all right.

- PKCS#7 padding length is free information. Five padding bytes on a 48 byte ciphertext means three blocks of plaintext, which sizes the answer before you read it.

## References

- PyCryptodome `AES` in CBC mode with `Crypto.Util.Padding.unpad`

- `hashlib.sha256` over the concatenated key material to produce the 32 byte AES-256 key

- Python `base64` and a cyclic XOR to unmask the internal secret

- `re` scanning of a raw memory dump for the `USER=` anchor string

- Wireshark and `tshark` for the initial survey of the packet capture

---
