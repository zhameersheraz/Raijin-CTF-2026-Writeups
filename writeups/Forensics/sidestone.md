---
title: "Sidestone"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/sidestone"
---

# Sidestone

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/sidestone) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A SIP/RTP capture of a radio dispatch desk. The desk operator hears the radio net through a monitoring stream, and the interesting part of the recording is not the audio but the small difference between what was transmitted and what came back at the desk. The capture holds two calls, one of them is a decoy, and inside the real one the data is carried as single sample LSB flips spread over eight bursts of an 8 kHz stream. The flag arrives as a length prefixed blob with a CRC32 trailer, which makes the decode self-checking.

Original challenge description:

> At 23:16, a Raijin dispatch operator heard their own voice come back half a beat late. The recorder marked the call clean. We pulled the gateway trace before the night shift reset it. What came back on the line?

`Author: Zor0ark`

**What was provided:** the RTP capture of the dispatch console, with SIP signalling and RFC 2833 DTMF events interleaved with the media.

![The artwork that came with the challenge](../../site/assets/artwork/sidestone.png)

*The artwork that came with the challenge*

## Initial Analysis

The first pass was counting sessions. There were two SIP dialogs with media, one on the `10.31.9.x` subnet and one on `10.31.8.x`. The `10.31.9.x` call is the decoy, it has clean audio and nothing else.

In the `10.31.8.x` call there are two RTP sources. The radio stream comes from `10.31.8.12` and the desk stream from `10.31.8.40`, and the desk stream is the radio stream delayed, which is what a monitoring feed looks like. The desk stream also has duplicated and reordered packets, which is normal for a bridged path and has to be cleaned before anything can be compared.

## Methodology

The plan was: identify the two media streams, rebuild the desk stream in order, align it against the radio stream, then look only at the samples that differ.

- RTP has no global ordering across packets, so sequence numbers are the only ordering truth. Duplicates have to be dropped before sorting or the diff is noise.

- Cross-correlation over the raw bytes finds the delay without guessing, and here it came out as exactly 33 samples.

- After alignment only a couple of hundred samples differ at all, and each differs by one bit in the LSB. That pattern is a data channel, not codec noise.

- RFC 2833 DTMF events appear in the capture as separate RTP events and they are the natural framing markers for the bursts.

- A length header plus a CRC32 means the decode can be verified instead of trusted.

## Exploitation / Solution

### Step 1: Two calls, one of them a decoy

Enumerating the RTP sources showed the decoy immediately, a single stream on `10.31.9.x` with no second stream to compare against. The `10.31.8.x` call has the pair that matters.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 extract.py sidestone.pcap
[+] radio 10.31.8.12 : 812 packets, 160000 samples
[+] desk  10.31.8.40 : 806 packets (11 dup, 9 out of order) -> 160000 samples
[+] 10.31.9.x = single stream, decoy
```

```console
import numpy as np

def rebuild(packets):
    """packets: list of (seq, payload). Dedup then sort by sequence."""
    by_seq = {}
    for seq, payload in packets:
        by_seq.setdefault(seq, payload)      # drop duplicates
    out = b"".join(by_seq[s] for s in sorted(by_seq))
    return np.frombuffer(out, dtype=np.uint8)
```

### Step 2: Aligning the desk stream

Deduplicating by sequence number and sorting by sequence number gave a clean contiguous stream. Cross-correlation against the radio stream then put the delay at exactly 33 samples, which is also a sanity check that the two streams are the same signal.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 align.py radio.raw desk.raw
[+] cross-correlation peak at +33 samples
[+] desk = radio delayed by exactly 33 samples
```

```console
def best_shift(radio, desk, window=2000):
    best, best_score = 0, -1
    for shift in range(0, 128):
        score = int(np.count_nonzero(radio[shift:shift + window] == desk[:window]))
        if score > best_score:
            best, best_score = shift, score
    return best
```

### Step 3: Only the flips differ

After the shift was applied the two streams were identical except for a small set of samples, and every one of those differed only in the least significant bit. Grouping the differing samples gave nine bursts, one of them at the SIP INFO tick.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 diff.py radio.raw desk.raw
[+] differing samples : 200
[+] all differences are LSB flips : True
[+] burst layout: 9 bursts of 24 cells x 8 samples
[+] burst 0 sits at the SIP INFO '+6400' tick, the rest follow the DTMF digits
```

```console
radio = np.frombuffer(open("radio.raw", "rb").read(), dtype=np.uint8)
desk = np.frombuffer(open("desk.raw", "rb").read(), dtype=np.uint8)
aligned = np.roll(desk, -33)

diff = np.nonzero(radio != aligned)[0]
print("differing samples:", len(diff))
print("all LSB only:", bool(np.all((radio[diff] ^ aligned[diff]) == 1)))
```

### Step 4: Cells, symbols and the digit order

The first burst sits at the SIP INFO `+6400` tick and is a calibration pattern, not data. Every other burst is 24 cells of 8 samples with exactly one flipped sample per cell, and the position of the flip inside its cell is the symbol. Eight positions give exactly 3 bits.

Each burst starts just after one RFC 2833 DTMF digit, and the digits do not arrive in numeric order. They arrive as 6, 2, 8, 1, 5, 3, 7, 4 while the data itself runs in digit order 1 through 8, and the tail padding landing in digit 7 and digit 8 confirmed it.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 cells.py
[+] calibration burst at the '+6400' SIP INFO tick, skipped
[+] data bursts: 8, per burst 24 cells x 8 samples
[+] one flipped sample per cell, offset 0-7 -> 3 bit symbol
$ python3 dtmf.py sidestone.pcap --assign
[+] RFC 2833 digits in capture order: 6 2 8 1 5 3 7 4
[+] reordered by digit: 1 2 3 4 5 6 7 8, padding in digit 7 and 8
```

```console
def symbols_from_burst(samples):
    """samples: the 24 cells x 8 samples of one burst."""
    syms = []
    for cell in range(24):
        chunk = samples[cell * 8:(cell + 1) * 8]
        offsets = [i for i, v in enumerate(chunk) if v & 1]
        assert len(offsets) == 1, "cell must hold exactly one flipped sample"
        syms.append(offsets[0])          # value 0-7, i.e. 3 bits
    return syms

def bits_from_symbols(syms):
    return "".join(format(s, "03b") for s in syms)
```

### Step 5: Decoding and verifying

The symbol stream gave a length prefixed blob with a CRC32 trailer. The two byte header said 51 and the body was 51 bytes, and the four trailing bytes were the CRC32 of the body. Both checks pass, so the decode is exact and not a coincidence.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 decode.py
[+] header length field : 51
[+] body length         : 51  (match)
[+] crc32 of body       : adce4aae
[+] trailer             : adce4aae  (match)
[+] body: RAIJIN{w41t_v01p_st3g_1s_4ctu4lly_4_th1ng??_113026}
```

```console
import binascii

raw = bytes.fromhex(payload_hex)
length = int.from_bytes(raw[:2], "big")
body = raw[2:2 + length]
trailer = raw[2 + length:2 + length + 4]

assert len(body) == length
assert trailer == (binascii.crc32(body) & 0xFFFFFFFF).to_bytes(4, "big")
print(body.decode())
```

## Flag

```
RAIJIN{w41t_v01p_st3g_1s_4ctu4lly_4_th1ng??_113026}
```

The double question mark at the end of the body is intentional and part of the flag.

## Lessons Learned

- When two streams are the same signal, align them before reading anything. The 33 sample delay turned a wall of audio into a diff.

- Clean the transport before you compare. Duplicated and reordered RTP packets bury a 200 sample signal in noise if you diff the raw capture.

- A pattern that differs by one bit is a channel, not corruption. Single LSB flips in a small number of samples is a payload.

- Framing markers on the wire can be out of order. The DTMF digits arrived as 6, 2, 8, 1,

5, 3, 7, 4 and the data was still in digit order, so the reorder was the whole trick.

- A length header and a CRC32 turn a decode into a proof.

## References

- Wireshark and tshark for the SIP/RTP session listing and the RFC 2833 event extraction

- Python 3 with numpy for the stream rebuild, the cross-correlation and the diff

- RFC 2833 RTP payload for telephone events, the source of the DTMF framing

- RFC 3550 for the RTP sequence number semantics used to deduplicate and reorder

- CRC32 as the trailer check, computed with binascii

---
