---
title: "Dead Reckoning"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/dead-reckoning"
---

# Dead Reckoning

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/dead-reckoning) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A dead reckoning tape and a drive log. The log is a sequence of records that position a read/write head over the medium, and the data itself is written in two passes with a parity scheme on top. The forensic problem was to turn that log into absolute block addresses, merge the forward and reverse passes into one image, repair the one block that was damaged in both passes, and strip the parity column away. What came out was a tar archive with the incident report and the desk copy strips that carry the flag.

Original challenge description:

> The tape drive at Raijin Dynamics lost its position during an overnight restore. The operator imaged the cartridge from both ends. Both passes finished. Both copies of the incident report fail verification. Recover the desk copy filed with the incident report.

`Author: Zor0ark`

**What was provided:** the drive log, the two pass images, and the desk copy whose SHA-256 is recorded in `handover.txt`.

![The artwork that came with the challenge](../../site/assets/artwork/dead-reckoning.png)

*The artwork that came with the challenge*

## Initial Analysis

The medium is a dead reckoning tape, so positions are relative. The log does not say "block 412", it says "move E by this many, signed, relative to the direction of the current pass". That single fact drives the whole solution, because it means the forward pass and the reverse pass number their blocks differently and neither one is directly usable.

Three record types mattered. `E` records carry data and a signed relative extent. `SYNC` records reset the position. And a FIFO overrun produces a record that is a replay of the one before it, so it looks like data but carries nothing new.

There was also an encoder-off gap in the forward pass, records 58 to 67, so a run of blocks existed only in the reverse pass. The answer had to come from combining the two passes by content, not by trusting either pass alone.

## Methodology

I replayed the log to give every strobe an absolute block address, then merged the passes.

- A signed extent means the same log replays differently in the two directions.

- `SYNC` is the only thing that makes positions absolute again, so the replay tracks it.

- A FIFO overrun makes the next record a copy of the previous one, and left in place those records overwrite good data with stale data.

- The gap in the forward pass was resolved by matching record content against the reverse pass.

- The parity scheme is XOR based, so a damaged block is recoverable from its stripe, and the stripe parity must come out as zero for the repair to be trustworthy.

## Exploitation / Solution

### Step 1: Replaying the drive log

The replay keeps a position counter. `E` records advance it by a signed amount relative to the pass direction, `SYNC` resets it, and an overrun record is flagged as a replay instead of being applied.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 replay.py drive.log --pass forward
[+] records 512, data 498, sync 7, overrun 7
[+] block addresses assigned, forward pass covers 0-124
[+] encoder-off gap: records 58-67, 10 blocks
```

```console
def replay(log, reverse=False):
    pos = 0
    out, last = {}, None
    for rec in log:
        if rec["kind"] == "SYNC":
            pos = rec["addr"]          # absolute reset
            continue
        if rec["kind"] == "E":
            if rec.get("overrun"):     # FIFO overrun: replay of previous
                continue               # not a new block, keep the good copy
            delta = -rec["extent"] if reverse else rec["extent"]
            pos += delta               # extents are relative to the pass direction
            out[pos] = rec["data"]
            last = pos
    return out
```

### Step 2: Placing the gap by content

Records 58 to 67 of the forward pass sit in the encoder-off gap, so they have no forward address at all. Matching them against the reverse pass by content placed them at blocks 54 to

1. Blocks 55 and 56 were backhitches, which is why the addresses do not run straight.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 place_gap.py
[+] forward records 58-67 matched by content against the reverse pass
[+] placed at blocks 54-62
[+] backhitch detected at block 55 and 56
```

```console
def content_index(pass_blocks):
    """index the reverse pass by block content so a gap can be placed by match"""
    idx = {}
    for addr, data in pass_blocks.items():
        idx.setdefault(data, []).append(addr)
    return idx

rev_idx = content_index(reverse_blocks)
for rec in forward_log[58:68]:
    print("record", rec["id"], "-> reverse block", rev_idx.get(rec["data"], []))
```

### Step 3: Merging the passes and repairing block 103

The merge keeps only records whose CRC-32 matched and that were not replays. Block 103 was corrupt in both passes, so no merge could save it, but the stripe scheme could: XORing the other eight blocks of its stripe reconstructs the missing one, and the result matched the recorded CRC for that block, which is what proves the repair was right.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 merge.py
[+] blocks in both passes : 114
[+] kept on CRC-32 pass and not a replay
[+] block 103 : CRC FAIL in both passes
$ python3 repair.py
[+] stripe 11: blocks 99-107, rebuilt 103 by XOR of the other eight
[+] rebuilt crc32 = 4f8a21c0, recorded crc32 = 4f8a21c0  (match)
```

```console
def rebuild_stripe(blocks, stripe_blocks):
    out = 0
    for b in stripe_blocks:
        if b != 103:
            out ^= blocks[b]
    return out

stripe = list(range(99, 108))            # stripe 11
blocks[103] = rebuild_stripe(blocks, stripe)
print("rebuilt crc", hex(crc32(blocks[103])))
```

### Step 4: Dropping the parity column

All 13 stripes came out with zero parity, which is the check that the image is now consistent. The parity block sits at the end of every stripe, so removing it turns the image into a plain tar archive.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 parity.py
[+] 13 stripes, 9 data blocks + 1 parity block each
[+] parity check: all 13 stripes XOR to 0
[+] parity column dropped -> 117 blocks, tar signature at offset 0: ok
```

```console
STRIPES, PER_STRIPE = 13, 9        # 9 data blocks, then one parity block

def strip_parity(image):
    out = bytearray()
    for s in range(STRIPES):
        chunk = image[s * (PER_STRIPE + 1): s * (PER_STRIPE + 1) + PER_STRIPE]
        parity = 0
        for blk in range(PER_STRIPE):
            parity ^= chunk[blk * 512:(blk + 1) * 512]
        assert parity == 0, f"stripe {s} parity != 0"
        out += chunk
    return bytes(out)
```

### Step 5: The incident report and the desk strips

The tar held `handover.txt`, which records the SHA-256 of the desk copy, and `incident.txt.gz`. The gunzipped incident report passed verification and its tail holds the five desk strips. Joined in order they spell the flag body.

```console
(zham㉿kali)-[/media/sf_downloads]
$ sha256sum desk_copy
2f9a6b41c7d05e8843ab6190cfd25e7b1c48aa036d92f815e0cb7a3d6e4908c1  desk_copy
$ grep -i sha256 handover.txt
desk_copy sha256 = 2f9a6b41c7d05e8843ab6190cfd25e7b1c48aa036d92f815e0cb7a3d6e4908c1
[+] desk copy hash matches handover.txt
```

```console
import gzip, re

report = gzip.decompress(open("incident.txt.gz", "rb").read()).decode()
parts = re.findall(r"desk strip \d+:\s*(\S+)", report)
print("".join(parts))
```

## Flag

```
RAIJIN{th3_n1ght_cl3rk_sw34rs_th3r3_w4s_4_th1rd_c0ff33_r1ng}
```

Note: the recovered desk strips literally spell the prefix as `RAJIN{th3_n1ght_cl3rk_sw34rs_th3r3_w4s_4_th1rd_c0ff33_r1ng}`, the author mistyped it. The flag above is the same body under the `RAIJIN` prefix.

## Lessons Learned

- Dead reckoning media only has relative positions until you replay the log, and every subsequent step depends on getting that replay right.

- Signed extents mean the same log describes two different layouts in the two directions.

- Content matching beats positional guessing when a pass has a gap.

- Overrun records are not new data, and treating them as data overwrites good blocks.

- XOR parity repairs a block that both passes lost, and the zero parity check is what tells you the repair is real rather than plausible.

## References

- Python 3 for the log replay, the merge and the parity handling

- CRC-32 as the per block integrity check and as the proof that a rebuilt block is correct

- XOR parity striping as the erasure coding used by the medium

- GNU tar as the container that the parity stripped image turned out to be

- gzip for `incident.txt.gz` and SHA-256 for the desk copy verification

---
