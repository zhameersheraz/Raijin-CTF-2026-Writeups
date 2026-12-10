---
title: "audit"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/audit"
---

# audit

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/audit) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

An audit evidence pack that had to be opened without ever running any of it. The bundle was a QR code on a keycard, an encrypted 7z archive, an Excel workbook with a macro, a password protected zip and a set of notes. The workbook hid four shares, each behind a different Excel feature: phonetic runs, coloured comment text, formulas on a hidden sheet and encrypted custom XML parts. The shares plus the manifest order produced the vault password, and the vault held the flag.

Original challenge description:

> RAIJIN Dynamics' quarterly audit workstation was seized during an internal investigation. The audit workbook is locked inside an encrypted evidence container. Recover the four audit shares from the workbook, find the manifest that records their order and verification hashes, and open the final vault. PS. The workbook is macro-enabled. Analyze it at your own risk ;).

`Author: Zor0ark`

**What was provided:** `keycard.png`, the encrypted 7z archive, `ledger.xlsm`, `vault.zip` and `audit_notes.txt`.

## Initial Analysis

`audit_notes.txt` was the most useful file in the pack and it read like a checklist. It said that not every annotation is written in black ink, that phonetic metadata is still metadata, that cached values are not evidence, and that Share 4 and the manifest share the same key material. Each line points at one of the four hiding places.

The 7z archive was the first wall. There was no 7z binary and no network in the sandbox, and the archive header was encrypted too, so the usual "read the header and look for the password" trick does not work. The QR code on the keycard was the password source.

## Methodology

Everything was done by parsing the files statically. No macro was executed and no formula was evaluated by Excel.

- The QR code was decoded locally and its payload used as the archive password.

- Since the header is encrypted, a real 7z decryptor was written rather than a header parser.

- The workbook is a zip, so the sheets, comments and custom XML were read from the package.

- Phonetic runs are `rPh` entries in the shared string table, findable without rendering.

- Comment text carries a run per colour, so the green runs can be isolated from the others.

- The hidden sheet stores formulas and Excel cached `#VALUE!`, so I evaluated them by hand.

- The custom XML payloads carry their own IV, so one passphrase decrypts share and manifest.

## Exploitation / Solution

### Step 1: The keycard QR is the archive password

The QR code in `keycard.png` decoded to `RAIJIN-AUDIT-7G14J4OH34`, which is the 7z password. With no 7z tool and no network available, I wrote a small 7z decryptor that handles the encrypted header and the payload, and it produced `ledger.xlsm`, `vault.zip` and the notes.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 qr.py keycard.png
[+] QR decoded: RAIJIN-AUDIT-7G14J4OH34
$ python3 sevenz.py evidence.7z 'RAIJIN-AUDIT-7G14J4OH34'
[+] header encrypted, decrypting header block
[+] 3 entries: ledger.xlsm, vault.zip, audit_notes.txt
```

```console
def qr_payload(png):
    return decode_qr(png).payload.decode()   # local decoder, no network

PASSWORD = qr_payload("keycard.png")           # RAIJIN-AUDIT-7G14J4OH34
key = kdf7z(PASSWORD, salt, cycles)            # header is encrypted too
plain = aes_cbc_decrypt(key, header_block)
```

### Step 2: The notes point at the hiding places, and Share 1 is phonetic

Four hints, four shares. Each names the Excel feature that carries a share. Share 1 is in the phonetic guide runs of cell A1, the `rPh` entries of the shared string table, and the visible `deadbeef` value is a decoy.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat audit_notes.txt
not every annotation is written in black ink
phonetic metadata is still metadata
cached values are not evidence
Share 4 and the manifest share the same key material
$ python3 share1.py ledger.xlsm
[+] cell A1 visible value: deadbeef (decoy), phonetic runs found: 18
[+] phonetic text: SHARE_1_{3a37dfe7}
```

```console
import re, zipfile

def phonetic_runs(xlsx, sheet="xl/sharedStrings.xml"):
    xml = zipfile.ZipFile(xlsx).read(sheet).decode()
    runs = re.findall(r"<rPh[^>]*>(.*?)</rPh>", xml, re.S)
    return "".join(re.sub(r"<[^>]+>", "", r) for r in runs)
```

### Step 3: Share 2 is written in colour

The comment on cell B7 has letters in many colours. Only the green runs spell `SHARE_2_{02393e0f}`, the rest is noise.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 share2.py ledger.xlsm
[+] comment on B7: 214 runs, 6 distinct colours
[+] green runs : SHARE_2_{02393e0f}, other colours: noise (92 runs)
```

```console
import re, zipfile

def comment_runs(xlsx, path):
    xml = zipfile.ZipFile(xlsx).read(path).decode()
    for m in re.finditer(r"<w:r>(.*?)</w:r>", xml, re.S):
        run = m.group(1)
        color = re.search(r'w:color w:val="([0-9A-Fa-f]{6})"', run)
        text = "".join(re.findall(r"<w:t[^>]*>(.*?)</w:t>", run, re.S))
        yield color.group(1) if color else None, text
```

### Step 4: Share 3 is built by formulas, not cached values

The veryHidden sheet named `.` holds formulas over `Resultz`, and Excel had cached `#VALUE!` for all of them, so reading the cell values gave nothing. Evaluating the formulas produced VBA source, and the first string in it reversed to `SHARE_3_{a6c8bbc2}`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 share3.py ledger.xlsm
[+] sheet '.' cached values: all #VALUE!, evaluated 41 formulas over Resultz
[+] first string in the generated source: '}2cbb8c6a{_3_ERAHS'
[+] reversed: SHARE_3_{a6c8bbc2}, the later 'HIDDEN' assignment ignored (decoy)
```

```console
def evaluate(formula_cells, values):
    """evaluate the formulas ourselves, Excel cached #VALUE! for all of them"""
    for cell, formula in formula_cells:
        src = formula.lstrip("=").replace("Resultz!", "values[")
        values[cell] = eval(src, {"values": values, "len": len, "chr": chr})
    return values
```

### Step 5: Share 4 and the manifest share a key

The `customXml` part of the workbook holds two encrypted payloads, Share 4 and the manifest. The key is the SHA-256 of the passphrase `audit-1fz95h165z7q0467boid`, found on the hidden `Manifest` sheet, and each payload carries its own IV as its first 16 bytes. The manifest gave the share order `1 -> 3 -> 4 -> 2` and the vault key rule, the SHA-256 of that concatenation.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 share4.py ledger.xlsm
[+] passphrase on hidden Manifest sheet: audit-1fz95h165z7q0467boid
[+] key = sha256(passphrase), IV = first 16 bytes of each payload
[+] payload 1 -> SHARE_4_{a299e490}
[+] payload 2 -> manifest, order 1 -> 3 -> 4 -> 2, all four hashes match
```

```console
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

def decrypt_payload(blob, passphrase):
    key = hashlib.sha256(passphrase.encode()).digest()
    dec = Cipher(algorithms.AES(key), modes.CBC(blob[:16])).decryptor()
    return unpad(dec.update(blob[16:]) + dec.finalize())
```

### Step 6: The vault

`vault.zip` uses WinZip AES-256, so it was decrypted by hand with PBKDF2 and the AES-CTR data stream. The password is the lowercase hex SHA-256 of the shares concatenated in that order.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 vault.py vault.zip
[+] WinZip AES-256, PBKDF2-HMAC-SHA1, 1000 iterations
[+] password = sha256(concat(SHARE_1..,SHARE_3..,SHARE_4..,SHARE_2..)) hex
[+] header decrypted, 2 entries
[+] audit_verified.txt: RAIJIN{4ud1t_1n_7h3_v3ry_h1dd3n_5h33t5}
```

```console
import hashlib

def vault_password(shares, order):
    joined = "".join(shares[i] for i in order)
    return hashlib.sha256(joined.encode()).hexdigest().lower()
```

## Flag

```
RAIJIN{4ud1t_1n_7h3_v3ry_h1dd3n_5h33t5}
```

The flag was verified.

## Lessons Learned

- A note that says "cached values are not evidence" is an instruction to evaluate the formulas yourself, reading the cached values would have stopped the chain.

- Office formats are zip files. The phonetic runs, the coloured comments and the encrypted custom XML are all readable straight out of the package.

- "Written in black ink" means colour is a channel. The green runs carried the share and the other five colours were padding.

- When a shared key appears twice, look for one passphrase and two payloads.

- Doing the crypto by hand is often faster than trying to get a tool.

- I never ran any macros, every value came from parsing the files statically.

## References

- Python 3 with zipfile for the OOXML package parsing

- A local QR decoder for the keycard image, no network access used

- PBKDF2-HMAC-SHA1 and AES-256 as the WinZip AES key derivation and data stream

- The cryptography library for the AES-CBC and AES-CTR operations

- OOXML parts, `sharedStrings.xml` for phonetic runs and `customXml` for the payloads

---
