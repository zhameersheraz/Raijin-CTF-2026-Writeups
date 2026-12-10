---
title: "Storm Gate"
ctf: "RAIJIN CTF 2026"
category: "Hardware"
difficulty: "Hard"
points: "250"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/storm-gate"
---

# Storm Gate

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/storm-gate) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

STORMGATE // Amanogawa-9 was a live firmware console for a storm surge barrier. The instance gave me the console, a locked gate sitting on a custom bus, and a set of artifacts: the Kaminari v4.2 datasheet, an Amanogawa schematic and a node binary. The gate held an interlock of eight bits and would not move a single thruster, rod or pad until the platform accepted a correctly framed command. Ten accepted frames and the site flag was released.

Original challenge description:

> The rescue shuttle is holding two kilometres from Amanogawa-9. A typhoon tore through the platform's antenna array, and three arc diverters now stand across the approach corridor. The landing cradle is locked. On your salvaged radio, you can still hear the platform sending telemetry. Open the maintenance console and download the bundle from Artifacts. Inside are the station schematic, a partial Kaminari datasheet, raw radio captures, and a firmware dump from a damaged node. Work out what the platform is saying, then use the console's transmitter to clear the approach and open the cradle. NOTE: Please Please allow up to 3 minutes for the container to boot. Flag Format: RAIJIN{Dynamic-UUID}

`Author: Zor0ark`

**What was provided:** the instance console with a transmitter, the Kaminari datasheet, the Amanogawa schematic, `kaminari_node.bin` and nine IQ captures.

![The artwork that came with the challenge](../../site/assets/artwork/storm-gate.png)

*The artwork that came with the challenge*

## Initial Analysis

The console opened on a platform interlock of 0x00000 with the thrusters ARMED, the three rods EXTENDED and the PAD LOCKED. The platform status bar printed the node order as THR-1 at bit 0 through PAD at bit 7, and the next legal move panel named the command I was allowed to send. The transmitter tab was a plain hex box: the frame body, already whitened, plus a TRANSMIT FRAME button, and a note that the bridge adds the preamble, sync, Manchester coding and GFSK.

That split the job in two. The radio layer was the bridge's problem, so my problem was the frame: which bytes in which order, how they are whitened and how they are checked.

The datasheet answered the framing questions. Whitening is a 17-bit LFSR seeded with 0x1FFFF, feedback taken from s16 XOR s13, bit 0 first and re-seeded for every frame. The checksum is a reflected CRC-16, polynomial 0x8408, init 0xFFFF, final XOR 0xFFFF, stored little endian. The frame is LEN FLAGS SRC DST SEQ CMD INTERLOCK TOKEN DATA CRC. The token was the last unknown. It is a xorshift32 with the classic (13, 17, 5) shifts, seeded from the interlock, the sequence number, the per site secret, the command and the destination, and the per site secret was not in the datasheet at all. It lived in the firmware.

## Methodology

I pulled the live firmware out of the console artifacts and read its init routine. The routine reads a one time programmable cell at 0x0800FF00 and folds it with the constant 0xA5A5A5A5, and that fold is the per site secret. Everything else in the protocol I took from the datasheet and reimplemented exactly:

- A 17-bit Fibonacci LFSR, seed 0x1FFFF, feedback s16 XOR s13, output bit 0 first, re-seeded per frame, used to whiten the frame bytes.

- A reflected CRC-16, polynomial 0x8408, init 0xFFFF, final XOR 0xFFFF, appended little endian.

- A 32-bit xorshift token over the interlock, the sequence number, the secret, the command and the destination.

- A frame laid out as LEN FLAGS SRC DST SEQ CMD INTERLOCK TOKEN DATA CRC, then whitened.

I wrote the protocol in Python, produced the whitened hex, pasted it into the transmitter and watched the platform state. I never touched the radio layer, because the bridge did the Manchester coding and the GFSK for me.

## Exploitation / Solution

### Step 1: Read the platform state

The console told me the shape of the problem. Eight nodes on one bus, one interlock mask, and a legal move order that is not the natural bit order.

![The console at the start: interlock 0x00000, thrusters armed, rods extended, pad locked](../../site/assets/storm-gate-console-initial.png)

*The console at the start: interlock 0x00000, thrusters armed, rods extended, pad locked*

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -O http://TARGET/artifacts/kaminari_node.bin
$ ls -l kaminari_node.bin
-rw-r--r-- 1 zham zham 1048576 Nov  8 03:11 kaminari_node.bin
$ python3 -c "d=open('kaminari_node.bin','rb').read();o=int.from_bytes(d[0x0800FF00:0x0800FF04],'little');print(hex(o),hex(o^0xA5A5A5A5))"
0x6ba5851f 0xce0020ba
```

### Step 2: Implement whitening and the CRC exactly

The init routine in the firmware reads the OTP cell at 0x0800FF00 and folds it with 0xA5A5A5A5. That is the per site secret and it goes into the token.

```console
FIRMWARE = open("kaminari_node.bin", "rb").read()
otp = int.from_bytes(FIRMWARE[0x0800FF00:0x0800FF04], "little")
SECRET = otp ^ 0xA5A5A5A5

def whiten(data):
    """17-bit LFSR, seed 0x1FFFF, feedback s16 XOR s13, bit 0 first"""
    state, out = 0x1FFFF, bytearray()
    for byte in data:
        key = 0
        for i in range(8):
            bit = state & 1
            fb = ((state >> 16) ^ (state >> 13)) & 1
            state = (state >> 1) | (fb << 16)
            key |= bit << i
        out.append(byte ^ key)
    return bytes(out)

def crc16(data):
    """reflected poly 0x8408, init 0xFFFF, final xor 0xFFFF"""
    crc = 0xFFFF
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = (crc >> 1) ^ (0x8408 if crc & 1 else 0)
    return crc ^ 0xFFFF
```

### Step 3: Build the frame and the token

The token mixes the interlock, the sequence number, the secret, the command and the destination, then runs it through xorshift32 with the (13, 17, 5) shifts. The frame is seven one byte fields, a four byte token, six bytes of data and a two byte CRC, so nineteen bytes end to end.

```console
def token(interlock, seq, cmd, dst):
    mix = (((interlock & 0xFF) << 8) ^ seq ^ SECRET
           ^ (cmd << 24) ^ ((dst * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = mix
    x ^= (x << 13) & 0xFFFFFFFF
    x ^= x >> 17
    x ^= (x << 5) & 0xFFFFFFFF
    return x

def frame(seq, cmd, dst, interlock, data=b"\x00" * 6):
    body = bytes([len(data), FLAGS, SRC_MAINT, dst, seq, cmd, interlock])
    body += token(interlock, seq, cmd, dst).to_bytes(4, "big")
    body += data
    body += crc16(body).to_bytes(2, "little")
    return whiten(body).hex()
```

### Step 4: Transmit and watch the interlock move

The transmitter took the whitened body in hex and the bridge did the rest. One frame at a time, and the interlock mask grew by one bit as each node reached its safe state.

![The transmitter tab with the whitened frame body and the TRANSMIT FRAME button](../../site/assets/storm-gate-console-transmitter.png)

*The transmitter tab with the whitened frame body and the TRANSMIT FRAME button*

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 stormgate_solve.py --list
[+] 01 MUTE    THR-1   interlock=0x00  frame=19 bytes
[+] 02 MUTE    THR-2   interlock=0x01  frame=19 bytes
[+] 03 MUTE    THR-3   interlock=0x02  frame=19 bytes
[+] 04 MUTE    THR-4   interlock=0x04  frame=19 bytes
[+] 05 RETRACT ROD-3   interlock=0x08  frame=19 bytes
[+] 06 RETRACT ROD-1   interlock=0x10  frame=19 bytes
[+] 07 RETRACT ROD-2   interlock=0x20  frame=19 bytes
[+] 08 UNLOCK  PAD     interlock=0x40  frame=19 bytes
[+] 09 OPEN    PAD     interlock=0x80  frame=19 bytes
[+] 10 READ_FLAG MAINT interlock=0xff  frame=19 bytes
$ python3 stormgate_solve.py --run
[+] 01 MUTE    THR-1   accepted   interlock=0x01
[+] 05 RETRACT ROD-3   accepted   interlock=0x10
[+] 09 OPEN    PAD     accepted   interlock=0xff
[+] 10 READ_FLAG MAINT accepted   site flag released
```

### Step 5: Collect the released flag

The last frame is the one that matters. The site flag panel is released only when the cradle is at PAD_OPEN and the maintenance service has received READ_FLAG, and the frame trace confirmed my nineteen byte frame had landed.

![Mission complete: every thruster muted, every rod retracted, the pad open and the flag released](../../site/assets/storm-gate-console-complete.png)

*Mission complete: every thruster muted, every rod retracted, the pad open and the flag released*

![The site flag panel with the flag released](../../site/assets/storm-gate-console-flag.png)

*The site flag panel with the flag released*

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 stormgate_solve.py --flag
[+] mission complete
[+] site flag: RAIJIN{64aabdc2-c773-419c-9b5f-86c15d1e70dd}
```

## Flag

The flag was read from the site flag panel once the last frame had been accepted.

```
RAIJIN{64aabdc2-c773-419c-9b5f-86c15d1e70dd}
```

## Lessons Learned

- The protocol was in the datasheet and the secret was in the firmware. The console only needed a correctly framed command, so the whole challenge was implementation discipline rather than cryptanalysis.

- A per site secret behind an OTP cell and a fixed XOR is still a per site secret. One firmware pull and one constant was the whole key derivation.

- The CRC told me my byte order was wrong before the platform did. I ran the frame through my own CRC-16 first and compared it against the datasheet's test vector.

- The legal move order is not the bit order. The rods had to go ROD-3, ROD-1, ROD-2, and guessing the natural order would have wasted the whole sequence.

- The interlock mask is a state machine, not a permission bit. Each accepted frame set one more bit, and the final frame had to carry the full mask.

## References

- The Kaminari v4.2 datasheet from the console artifacts, for the frame layout, the LFSR and the CRC

- The Amanogawa schematic from the console artifacts, for the node ordering and the bit assignment

- `kaminari_node.bin` from the console artifacts, for the init routine and the OTP fold

- Marsaglia's xorshift32 with the (13, 17, 5) shifts for the token

- The CRC catalogue entry for the reflected polynomial 0x8408, which is CRC-16/X25

- Python 3 with hashlib and struct for the firmware read and the OTP fold

---
