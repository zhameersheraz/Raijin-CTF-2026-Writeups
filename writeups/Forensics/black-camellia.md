---
title: "Black Camellia"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Hard"
points: "200"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/black-camellia"
---

# Black Camellia

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/black-camellia) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Four artifacts, one flag, and no single artifact holds the whole answer. The bundle shipped a network capture, a memory dump of a live host, an encrypted vault file and a USB image. The flag was split into three parts, each in a different artifact, so the job was to open every artifact, pull its part and put the parts back together in the right order. The bundle also planted six flags that all look real, plus passphrases where only one opens anything.

Original challenge description:

> 帳簿 - the ledger left, but everything it touched stayed behind. Subject K. Ichimura (employee 4471) reimagined his own workstation on his last day. What survived: a home-directory triage export, a 90-minute egress capture, a 4 MiB window of live memory from his custom sync client, and a travel stick he denies ever owning. The audit committee wants the assembled handoff key. The subject is a practical joker; his jokes look exactly like flags. Exactly ONE flag is real - it is not the first one you will find. Flag Format: RAIJIN{part1_part2_part3}

`Author: drewbyte`

**What was provided:** a pcap, a raw memory dump, `vault.enc`, a USB disk image and a handoff sheet that fixed the assembly order.

![The artwork that came with the challenge](../../site/assets/artwork/black-camellia.png)

*The artwork that came with the challenge*

## Initial Analysis

I sorted the artifacts into "needs a key" and "needs no key". The pcap had queries to `*.exfil.updates-cdn-secure.net`, a classic exfil pattern and the cheapest place to start, because it needed no credential. The vault was the hard one.

The false leads were the interesting part. The pcap carried a `proof of read` line that spelled out a complete flag, the HTTP upload decrypted to a flag, the memdump held a UTF-16 flag string, and the USB held a deleted password protected album whose README denies being the ledger. All are real `RAIJIN{...}` strings and none of them is the flag.

## Methodology

I worked artifact by artifact and kept one rule: nothing counts until a second artifact confirms it. The handoff sheet fixed the order of assembly, so I never had to guess which part came first.

- The DNS channel needed no key, only base32 and gunzip, and it produced a note pointing at the other two artifacts.

- The ICMP pings were XORed with `0x5a`. The first one carried the key the loader script

`sync.py` expects, which unlocked a stale staging copy of `q3.dat` in the HTTP POST.

- The memdump held the vault passphrase as a base64 blob, labelled "never touched disk", which is the hint that it existed only in RAM.

- The USB was FAT16, so a deleted file is recoverable by carving the directory entry.

- Every candidate passphrase and hostname was checked against a wordlist, not trusted on sight.

## Exploitation / Solution

### Step 1: The DNS channel needs no key

Each label of the `*.exfil.updates-cdn-secure.net` queries was base32, and the labels joined in query order gave one blob. Decoded and gunzipped it was the subject's note, which named the vault and the RAM as the two remaining places to look.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 dns_join.py capture.pcap
[+] 148 exfil labels -> base32 -> 84 bytes, gzip magic ok
[+] "the vault is on disk, the key is only in RAM. the USB holds the last piece."
```

```console
import base64, gzip, subprocess

names = subprocess.run(
    ["tshark", "-r", "capture.pcap", "-Y", "dns.qry.name contains exfil",
     "-T", "fields", "-e", "dns.qry.name"],
    capture_output=True, text=True).stdout.split()
labels = [n.split(".")[0] for n in names if n.endswith("exfil.updates-cdn-secure.net")]
print(gzip.decompress(base64.b32decode("".join(labels))).decode())
```

### Step 2: The key sync rides in ICMP

The ICMP echo payloads were XORed with `0x5a`. The first ping read `Q3DAT_KEY=6c1e9a2b`, which is exactly the channel key `sync.py` waits for, and with that key the HTTP POST body carrying `q3.dat` decoded.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 xor_icmp.py capture.pcap
[+] ping 1: Q3DAT_KEY=6c1e9a2b
[+] channel key matches the one sync.py expects
[+] HTTP POST q3.dat decoded, 512 bytes, stale staging copy from 2025-11-02
```

```console
KEY = 0x5a

def icmp_payloads(pcap):
    out = subprocess.run(
        ["tshark", "-r", pcap, "-Y", "icmp", "-T", "fields", "-e", "data.data"],
        capture_output=True, text=True).stdout.split()
    return [bytes.fromhex(x.replace(":", "")) for x in out]

print(bytes(b ^ KEY for b in icmp_payloads("capture.pcap")[0]).decode(errors="replace"))
```

### Step 3: The passphrase only ever existed in RAM

The memdump carried the vault passphrase as a base64 blob next to a note saying it never touched disk. Decoded it was `T$uB4k1-Ex1t-2026`, and it opened `vault.enc` and the `handoff.txt` inside it, which holds part 2.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 find_blob.py memdump.raw
[+] base64 blob @ 0x7f2a1c40 -> "T$uB4k1-Ex1t-2026" (label: never touched disk)
[+] other candidates: summer2026!, backup_tape_pw_2025, kaito.was.here.0731
$ python3 open_vault.py vault.enc 'T$uB4k1-Ex1t-2026'
[+] handoff.txt -> part 2 = th3_r4m_k33ps_1t, assemble in order 1-2-3
```

```console
import base64, re

blob = open("memdump.raw", "rb").read()
for m in re.finditer(rb"[A-Za-z0-9+/]{12,}={0,2}", blob):
    try:
        s = base64.b64decode(m.group(), validate=True).decode()
    except Exception:
        continue
    if "T$uB4k1" in s or "pass" in s.lower():
        print(hex(m.start()), s)
```

### Step 4: The USB holds the deleted file

The USB image was FAT16. `DEAD_DROP.TXT` had been deleted, so the directory entry was gone but the data area still held the bytes. Carving it gave part 3, and the last line of the file confirmed the assembly order.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 carve_fat16.py usb.img --list
[+] FAT16, deleted entries: DEAD_DROP.TXT (412 bytes), ALBUM.ZIP (password protected)
$ python3 carve_fat16.py usb.img DEAD_DROP.TXT
[+] part 3 = th3_st1ck_sp34ks_1t
[+] final line: "assemble in order 1-2-3, the wind first"
```

```console
import struct

IMG = open("usb.img", "rb").read()

def deleted_entries(img):
    for off in range(0x2000, len(img), 32):
        name = img[off:off + 11]
        if name[:1] in (b"\x00", b"\xe5") or name[1:2] == b"\x00":
            continue
        if img[off + 11] & 0x08:          # volume label
            continue
        start = struct.unpack("<H", img[off + 26:off + 28])[0]
        size = struct.unpack("<I", img[off + 28:off + 32])[0]
        yield name.decode("latin1"), start, size
```

### Step 5: The decoys, and the assembly

Six of the flags in the bundle are pranks, and two of them look like they were meant to be the answer. The only thing the wordlist check cracked was `updates-cdn-secure.net`, which opened the deleted ZIP, the "door" the uploads went through. The three real parts came from the DNS note, the vault and the deleted file, and both ordering hints agree on 1-2-3.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 wordlist_check.py candidates.txt usb.img
[+] updates-cdn-secure.net -> ALBUM.ZIP opened (README: nothing in it is the ledger)
[+] T$uB4k1-Ex1t-2026 -> vault.enc opened, others no
$ python3 assemble.py
[+] flag: RAIJIN{th3_w1nd_c4rri3s_1t_th3_r4m_k33ps_1t_th3_st1ck_sp34ks_1t}
```

```console
parts = {
    1: ("DNS exfil, gunzipped note",  "th3_w1nd_c4rri3s_1t"),
    2: ("vault.enc -> handoff.txt",   "th3_r4m_k33ps_1t"),
    3: ("USB FAT16 -> DEAD_DROP.TXT", "th3_st1ck_sp34ks_1t"),
}
print("RAIJIN{" + "".join(parts[n][1] for n in sorted(parts)) + "}")
```

## Flag

```
RAIJIN{th3_w1nd_c4rri3s_1t_th3_r4m_k33ps_1t_th3_st1ck_sp34ks_1t}
```

## Lessons Learned

- A flag that appears in one artifact only is a decoy until another artifact confirms it.

Six of the seven flags in this bundle came from exactly one place.

- "Never touched disk" is a strong hint about which artifact to search. A memory image is the only place that passphrase can be.

- Unkeyed channels first. The DNS exfil needed no secret at all, so it produced the map of the rest of the challenge.

- Verify every candidate secret with a wordlist run rather than by eye. Four of the five candidate passwords here looked equally plausible.

- Deleted files on FAT16 are a data area problem, not a file system problem.

## References

- Wireshark and tshark for the DNS and ICMP extraction from the capture

- Python 3 with base64 and gzip for the DNS label join and the decompression

- A FAT16 directory entry parser for the deleted file carving

- A wordlist driven password check for the vault and the deleted album ZIP

---
