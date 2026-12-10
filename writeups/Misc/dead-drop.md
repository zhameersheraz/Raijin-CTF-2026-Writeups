---
title: "Dead Drop"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/dead-drop"
---

# Dead Drop

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/dead-drop) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

The challenge is a dead drop with three parts and a key that is deliberately split in half. A poster on a wall sets the scene, a call recording carries one half of the key as keypad tones, and a radio capture carries the other half as text painted into a spectrogram. The ciphertext itself is a single file, drop.bin, and the flag only appears once both halves are joined and hashed into a key. The poster line "Not everything is in the voice" is the instruction that pushed me off the call recording and over to the radio.

Original challenge description:

> 通話 — Raijin leaves nothing in the open. Someone rang a number, waited for the beep, and typed a message with a thumb on a dial pad. Not a word of it was spoken. A radio was left running beside the phone, and it was not playing music. The drop is sealed. It will open for the one who has both halves, and for no one who has only one. Be patient. Listen with your eyes. Flag format: RAIJIN{...}

`Author: drewbyte`

**What was provided:** the poster, a call recording, a radio capture and `drop.bin`. I renamed the two recordings to `call.wav` and `radio.wav` so the commands below are readable.

![The artwork that came with the challenge](../../site/assets/artwork/dead-drop.png)

*The artwork that came with the challenge*

## Initial Analysis

The poster gives the shape of the whole challenge: a phone keypad with four keys lit, a waveform along the bottom, and a hint that the voice is only part of the story. The call recording turned out to be nothing but DTMF tones, so it carries the keypad half of the key and nothing else. The radio capture is a wideband spectrogram with two bands of text in it, one high and one low, which is what "not everything is in the voice" points at.

drop.bin opened as a binary blob with an eight byte header. The first eight bytes spell DROPMNIC, a magic string that told me the file was written by a tool of the same name and gave me the offset arithmetic for free. The brief's wording about the IV starting at byte 4 lined up with that magic: bytes 4 to 7 are the last four letters of the magic, MNIC, and the 16 byte IV starts right there.

The decoy was the lower band of the spectrogram, 63W43Y4X. It looks exactly like key material, sits in a clean and readable band, and is not part of the key. Joining it to MOTHLIGHT produced a SHA-256 that decrypted to garbage with no valid padding, which is what convinced me the upper band was the right half.

## Methodology

The work split into four clean pieces.

- Read the call recording as DTMF. I took an FFT over 40 ms windows, looked for the two dominant peaks, and matched them against the standard DTMF row and column frequency grid (697, 770, 852, 941 Hz and 1209, 1336, 1477, 1633 Hz). Each tone pair identifies one keypad cell.

- Turn keypad cells into letters using the layout printed on the poster. That produced MOTHLIGHT, the call half of the key.

- Read the radio spectrogram and take the upper band, FP227FL6, as the radio half. The lower band is a decoy.

- Join the halves with a pipe, hash with SHA-256, and use the 32 byte digest as an AES-256 key. The IV is drop.bin[4:20] and the ciphertext is everything after it.

The key point about the key is that the ciphertext is its own verifier. A wrong call half gives a wrong SHA-256, which gives a wrong AES key, which gives either an exception or a broken PKCS#7 padding. The decryption succeeding with clean padding is proof that both halves were read correctly, so I did not need a separate check on the keypad mapping.

## Exploitation / Solution

### Step 1: The poster, and what it points at

The poster is the only file that explains the theme, and its line "Not everything is in the voice" is the hint that splits the key across two media. The lit keypad keys are the model for decoding the call recording, and the waveform along the bottom is decoration.

### Step 2: Decode the call recording as DTMF

The call is a sequence of DTMF tones and nothing else, so a short FFT peak picker is enough. Each tone is a pair of frequencies, one from the low group and one from the high group, and each pair identifies one cell of the keypad.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 dmtf.py call.wav
[+] scanning the call for DTMF tone pairs
[+] every tone matched one row and one column of the standard grid
[+] decoded with the keypad layout from the poster: MOTHLIGHT
[+] call half of the key = MOTHLIGHT
```

```console
ROWS = [697, 770, 852, 941]
COLS = [1209, 1336, 1477, 1633]

def detect(chunk, sr):
    """Return the DTMF cell of one window, or None if it is not a tone."""
    spec = np.abs(np.fft.rfft(chunk * np.hanning(len(chunk))))
    freq = np.fft.rfftfreq(len(chunk), 1.0 / sr)
    def peak(targets):
        best = max(targets, key=lambda t: spec[np.argmin(abs(freq - t))])
        return best
    r, c = peak(ROWS), peak(COLS)
    if spec[np.argmin(abs(freq - r))] + spec[np.argmin(abs(freq - c))] < 0.2 * spec.max():
        return None
    return (r, c)

def tones(path, win=0.04):
    w = wave.open(path)
    sr = w.getframerate()
    x = np.frombuffer(w.readframes(w.getnframes()), dtype=np.int16).astype(float)
    n = int(win * sr)
    return [detect(x[i:i + n], sr) for i in range(0, len(x) - n, n)]
```

### Step 3: The radio half, and the decoy

The radio capture is a wideband spectrogram with two bands of text. FP227FL6 sits in the upper band around 17 kHz and 63W43Y4X sits lower, around 6 to 10 kHz. The lower one is the decoy: it reads like key material, but joining it to MOTHLIGHT gives a key that cannot decrypt anything.

![The radio spectrogram: FP227FL6 in the upper band, 63W43Y4X in the lower band](../../site/assets/dead-drop-radio-all.jpg)

*The radio spectrogram: FP227FL6 in the upper band, 63W43Y4X in the lower band*

```console
(zham㉿kali)-[/media/sf_downloads]
$ sox radio.wav -n spectrogram -x 1400 -y 500 -o radio-all.png
$ python3 bands.py radio-all.png
[+] upper band (~17 kHz) : FP227FL6
[+] lower band (~6-10 kHz): 63W43Y4X
[+] radio half of the key = FP227FL6
[+] the lower band is a decoy, the key never decrypts with it
```

### Step 4: The layout of drop.bin

The magic is the anchor for every offset. Bytes 0 to 7 are DROPMNIC, so bytes 4 to 7 are MNIC, and the IV starts exactly at byte 4 and runs 16 bytes. The ciphertext is whatever follows.

```console
(zham㉿kali)-[/media/sf_downloads]
$ xxd -l 8 drop.bin
00000000: 4452 4f50 4d4e 4943                             DROPMNIC
$ python3 -c "b=open('drop.bin','rb').read(); print('magic      ', b[:8]); print('bytes 4..7 ', b[4:8]); print('iv offset 4, ciphertext offset 20')"
magic       b'DROPMNIC'
bytes 4..7  b'MNIC'
iv offset 4, ciphertext offset 20
```

### Step 5: Derive the key and decrypt

The key is the SHA-256 of the two halves joined with a pipe, which is a 32 byte digest and therefore an AES-256 key. The plaintext is a short drop message with a label in front of the flag, and PKCS#7 padding validates it.

```console
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

key = hashlib.sha256(b"MOTHLIGHT|FP227FL6").digest()   # 32 bytes -> AES-256
blob = open("drop.bin", "rb").read()

assert blob[:8] == b"DROPMNIC"        # magic
iv = blob[4:20]                      # the 16 byte IV starts at byte 4
ct = blob[20:]                       # the ciphertext follows the IV

dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
pt = dec.update(ct) + dec.finalize()

pad = pt[-1]
assert pt[-pad:] == bytes([pad]) * pad      # valid PKCS#7 padding
print(pt)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve.py
b'DROP1:RAIJIN{d34d_dr0p_702393e0}'
[+] PKCS#7 padding valid
[+] flag = RAIJIN{d34d_dr0p_702393e0}
```

## Flag

```
RAIJIN{d34d_dr0p_702393e0}
```

## Lessons Learned

- A key split across two media doubles the work only if you trust one medium too much. The radio half was the one the poster hinted at and it was the decoy band inside the radio that cost the time.

- The magic string in a binary file is an offset table. DROPMNIC told me where the IV was without any guessing about alignment.

- Let the ciphertext grade the key material. Valid PKCS#7 padding after a CBC decryption is strong evidence that both halves of a split key were read right.

- A readable decoy is a trap. 63W43Y4X looks better than FP227FL6, it is lower, it is clearer, and it is worthless.

- **Alternative approaches:** the tones can also be decoded with a dedicated tool such as multimon-ng instead of a hand written FFT peak picker, and the spectrogram can be produced with sox or with Python and matplotlib. Both routes give the same two halves, and the AES step is identical either way.

## References

- DTMF frequency grid, the low group 697, 770, 852, 941 Hz and the high group 1209, 1336, 1477, 1633 Hz

- PKCS#7 padding, which is what proved the decryption was clean

- AES-256 in CBC mode with a 16 byte IV carried inside the file

- SHA-256 over the joined key halves as the key derivation step

- sox and Python with numpy for the audio analysis and the spectrogram

---
