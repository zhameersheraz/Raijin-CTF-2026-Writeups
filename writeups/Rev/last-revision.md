---
title: "Last Revision"
ctf: "RAIJIN CTF 2026"
category: "Rev"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/last-revision"
---

# Last Revision

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/last-revision) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Last Revision is a LinuxPDF, a PDF that boots a small RISC-V Linux machine inside the browser through its own JavaScript and shows a terminal on the page. The page is a decoy in the useful sense of the word: there is no need to type into that on-screen terminal, because the entire VM image sits in the PDF's JavaScript as base64 and zlib blobs. I pulled the filesystem out of the PDF, solved the puzzle offline against the extracted files, and only went back to the PDF at the end to read the register it had been carrying the whole time.

Original challenge description:

> They told us the system was gone. No disks survived. No backups remained. Everything had been erased. Yet someone managed to preserve the machine inside the last document it ever produced. The recovery process is still running. The archive is still sealed. And something about the evidence doesn't add up. One document. One surviving machine. One final revision. Sometimes, what preserves the truth is also what conceals it. Flag Format: RAIJIN{<0m3_1337_f14g_h3r3}

`Author: Zor0ark`

**What was provided:** a single PDF. I called it `last-revision.pdf` so the commands below are readable.

![The artwork that came with the challenge](../../site/assets/artwork/last-revision.png)

*The artwork that came with the challenge*

## Initial Analysis

The PDF renders a fake desktop with a terminal, and the obvious first move is to start typing into it. That path goes nowhere, because the interesting part of a LinuxPDF is that the machine is a real emulator running in JavaScript, and everything the emulator sees is therefore inside the file. I read the PDF's JavaScript instead of using the terminal, and the script carried the machine image as a set of base64 blobs that are zlib compressed.

Inflating them gave a small filesystem: eighteen recovery records under /var/log/recovery, an archive with a sealed envelope in it, a manifest, a table and a RISC-V binary called reconcile, which the README in the image describes as the checker. So the machine is not the puzzle, the files are the puzzle.

One detail explained a lot of confusion. Inside the running terminal the recovery records vanish, because the machine's /etc/fstab mounts a tmpfs over /var, so the logs never survive a boot. Reading the files out of the PDF sidesteps that entirely, which is a good argument for never trusting the sandboxed view of a system when the whole image is available to you.

## Methodology

The path was: take the PDF apart, recover the filesystem, work out which files are real, run the checker outside the browser, then take the register back out of the PDF.

- Extract the JavaScript from the PDF with qpdf and decode the base64 and zlib blobs into a filesystem tree.

- Read the README and the notes that came with the image. They describe twelve carrier files and the decoys among the eighteen records, and they say the checker wants them in dispatch order, which means by issue number and not by file number.

- Write a small RV32IM emulator so the RISC-V checker could be run offline, and capture what it prints and what it writes out.

- Read the revision register out of the PDF itself, where it is stored as 24 hidden zero size form fields named rev_00 to rev_23, each holding one hex byte.

- Derive the key with HKDF-SHA256 and decrypt the sealed envelope with AES-256-GCM.

The order was the part that took longest. Sorting by file number gives a plausible order that fails, because the records are numbered by file but issued in a different sequence, and the checker wants the issue order. The decoys are the records that the notes describe as a short sector, a corrupted body, a revision mismatch and a repeated stamp, and dropping them is what leaves the twelve carriers.

## Exploitation / Solution

### Step 1: Get the JavaScript out of the PDF

The emulator and the machine image are both inside the PDF's scripts. qpdf with the object streams disabled makes the content greppable, and the JavaScript carries the image as base64 blobs.

```console
(zham㉿kali)-[/media/sf_downloads]
$ qpdf --qdf --object-streams=disable last-revision.pdf qdf.pdf
$ python3 extract_js.py last-revision.pdf vm.js
[+] the emulator javascript is out of the PDF
[+] it carries the VM image as base64 + zlib blobs
```

### Step 2: Decode the blobs into a filesystem

Every blob is base64 and then zlib. Inflating them in order gives the tree of the machine, including the records, the sealed envelope and the checker.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unpack.py vm.js fs/
[+] decoded the blobs into a filesystem
[+] /var/log/recovery/event_001.rec .. event_018.rec
[+] /srv/archive/final.sealed      (aes-gcm envelope)
[+] /manifest.dat
[+] /opt/recovery/machine.tbl
[+] /opt/recovery/reconcile         (risc-v checker)
```

```console
import base64, zlib, re

js = open("vm.js", encoding="utf-8", errors="replace").read()
for i, b64 in enumerate(re.findall(r'([A-Za-z0-9+/]{300,}={0,2})', js)):
    try:
        raw = zlib.decompress(base64.b64decode(b64))
    except Exception:
        continue
    open(f"fs/blob_{i:02d}", "wb").write(raw)
    print(f"fs/blob_{i:02d}", len(raw))
```

### Step 3: Why the records vanish inside the terminal

The machine mounts a tmpfs over /var, so the recovery records live only in the image and are wiped as soon as the machine boots. That is the trap the PDF sets for anyone who tries to work inside the on-screen terminal.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -v '^#' fs/etc/fstab
tmpfs /var tmpfs rw,nosuid,nodev 0 0
[+] /var is a tmpfs, the recovery records disappear at boot
[+] working from the extracted image is the only way to keep them
```

### Step 4: Which files are carriers and which are decoys

The notes describe the symptoms of a bad record: a short sector, a corrupted body, a revision mismatch and a repeated stamp. Six of the eighteen records show one of those, and those six are not carriers. What is left is the set the checker wants.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat fs/opt/recovery/README
run reconcile --check with the 12 carrier files in dispatch order
dispatch order means the issue number, not the file number
$ python3 carriers.py fs/var/log/recovery
[+] records  : 18
[+] carriers : 12
[+] decoys   : 007 016 017 005 002 015
[+] dispatch order: 008 013 006 012 018 014 011 001 009 003 010 004
```

### Step 5: Run the checker under a home grown RV32IM emulator

The checker is a static RISC-V binary, so there is no library to call into. I wrote a small RV32IM emulator instead, which is enough for the subset the checker uses, and ran it offline against the twelve carriers in dispatch order.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 rv32.py fs/opt/recovery/reconcile --check 008.rec 013.rec 006.rec 012.rec 018.rec 014.rec 011.rec 001.rec 009.rec 003.rec 010.rec 004.rec
[*] rv32im emulator, running the checker
Terminal receipt verified.
[+] final state written to final_state.bin
[+] register index list written to index.txt, 16 entries
```

```console
MASK = 0xFFFFFFFF

def sx(v, bits):
    """Sign extend a field."""
    return v - (1 << bits) if v & (1 << (bits - 1)) else v

def step(self):
    inst = self.fetch()
    op, rd, f3 = inst & 0x7F, (inst >> 7) & 0x1F, (inst >> 12) & 7
    rs1, rs2 = (inst >> 15) & 0x1F, (inst >> 20) & 0x1F
    iimm = sx(inst >> 20, 12)
    simm = sx(((inst >> 25) << 5) | ((inst >> 7) & 0x1F), 12)
    a, b = self.x[rs1], self.x[rs2]
    if op == 0x37:   self.set(rd, inst & 0xFFFFF000)                 # LUI
    elif op == 0x17: self.set(rd, self.pc + (inst & 0xFFFFF000))     # AUIPC
    elif op == 0x6F: self.set(rd, self.pc + 4); self.pc += self.bimm(inst)
    elif op == 0x67: self.set(rd, self.pc + 4); self.pc = (a + iimm) & ~1
    elif op == 0x63: self.branch(f3, a, b, self.bimm(inst))
    elif op == 0x03: self.load(f3, a + iimm, rd)
    elif op == 0x23: self.store(f3, a + simm, b)
    elif op == 0x13: self.alu_imm(f3, a, iimm, rd, inst)
    elif op == 0x33: self.alu(f3, a, b, rd, inst)
    elif op == 0x73: return self.ecall()
    else: raise Exception(f"unhandled opcode {op:02x}")
    self.pc &= MASK
```

### Step 6: The register is in the PDF

The README says the revision register is in the document that was filed with the machine, which is the PDF itself. It is there as 24 hidden zero size form fields, rev_00 through rev_23, each holding a single hex byte. The checker also derives a 16 entry index list into that register, and those 16 picked bytes are the salt for the key derivation.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 formfields.py last-revision.pdf
[+] hidden form fields : 24
[+] names               : rev_00 .. rev_23
[+] each field holds one hex byte, 24 bytes of register in total
$ python3 salt.py register.hex index.txt
[+] salt = the 16 register bytes picked by the index list
```

### Step 7: Derive the key and open the envelope

The system value is a hash of a fixed label, the checker's final state and the terminal receipt. That value is the input keying material for HKDF-SHA256, the salt is the 16 register bytes and the info string names the platform. The additional authenticated data is the same platform label followed by the receipt. AES-256-GCM then opens the sealed envelope, and the plaintext is a tar with the flag inside it.

```console
import hashlib, hmac, io, tarfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

register = bytes.fromhex(open("register.hex").read().strip())   # 24 bytes
index = [int(x) for x in open("index.txt").read().split()]       # 16 entries
salt = bytes(register[i] for i in index)

receipt = b"Terminal receipt verified."
state = open("final_state.bin", "rb").read()
system = hashlib.sha256(b"NULL/OS/SYSTEM/v1" + state + receipt).digest()

prk = hmac.new(salt, system, hashlib.sha256).digest()
okm = hmac.new(prk, b"RAIJIN/NULL-OS/v1" + b"\x01", hashlib.sha256).digest()[:32]

aad = b"RAIJIN/NULL-OS/v1|" + receipt
sealed = open("fs/srv/archive/final.sealed", "rb").read()
plain = AESGCM(okm).decrypt(aad, sealed, None)

tar = tarfile.open(fileobj=io.BytesIO(plain))
print(tar.extractfile("evidence/final_flag.txt").read().decode())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unseal.py
[+] aes-256-gcm: authentication tag ok
[+] tar extracted, member evidence/final_flag.txt
$ cat evidence/final_flag.txt
RAIJIN{revision_8de1536541b728b9778da3df3ad0e014_11192026}
```

## Flag

```
RAIJIN{revision_8de1536541b728b9778da3df3ad0e014_11192026}
```

## Lessons Learned

- A LinuxPDF is a container, not a jail. Everything the emulated machine sees is inside the document, so extracting beats interacting.

- Order is data, not filenames. The checker wanted the issue order, and sorting by file number looked right and failed.

- A tmpfs over /var is a warning label. If the records vanish while the machine runs, the records were never meant to be read there.

- The register being in the PDF is the kind of clue that ties the last step back to the first one, and it is only visible if you keep reading the document instead of the extracted files.

- **Alternative approaches:** the checker could have been run under a full system emulator such as QEMU with user mode RISC-V support, which would have been faster to set up than writing an emulator. The register could also have been read straight out of the PDF with a form field parser, which is what formfields.py does.

## References

- qpdf with qdf output for the PDF streams, then base64 and zlib for the two layers the VM image is stored in

- The RV32IM instruction set, enough of it to run a static RISC-V checker

- HKDF-SHA256 for the key, and AES-256-GCM with its additional authenticated data

- PDF form fields, which is where the 24 byte revision register lives

---
