---
title: "Last Impression"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/last-impression"
---

# Last Impression

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/last-impression) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A print shop archive. The bundle holds a job database, its write ahead log, a macOS icon cache and a paper receipt for one print job: `receipt.txt`, `jobs.sqlite`, `jobs.sqlite-wal` and `PreviewCache.icns`. The job that was actually printed carries the release authorization, and that is the flag. The database that should describe it had been overwritten with a different job called `Calibration card`, so the job row and the image itself were both missing from the live files. The receipt was the only thing left that still described the target, because it recorded the SHA-256 of the PNG that came out of the printer.

Original challenge description:

> At 18:42, a label printer in the RAIJIN Dynamics dispatch room printed one emergency routing slip. By the time investigators reached the workstation, the job history showed an ordinary calibration card. The printer's completion receipt survived. Recover the slip that actually came out of the printer.

`Author: Zor0ark`

**What was provided:** `receipt.txt`, `jobs.sqlite`, `jobs.sqlite-wal` and `PreviewCache.icns`.

![The artwork that came with the challenge](../../site/assets/artwork/last-impression.png)

*The artwork that came with the challenge*

## Initial Analysis

I started with file types and sizes instead of content. `jobs.sqlite` is a plain SQLite database and `sqlite3` opened it without complaint, which is the first trap: the database is intact and valid, it just no longer contains the interesting row.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls -la print_queue/
-rw-r--r--  1 zham zham   1802 receipt.txt
-rw-r--r--  1 zham zham  40960 jobs.sqlite
-rw-r--r--  1 zham zham  28672 jobs.sqlite-wal
-rw-r--r--  1 zham zham  512000 PreviewCache.icns
$ file jobs.sqlite-wal PreviewCache.icns
jobs.sqlite-wal:  SQLite 3.0 WAL file, version 3007000, page size 4096
PreviewCache.icns:  MS Windows icon resource
$ cat receipt.txt
  RAIJIN PRINTWORKS - JOB RECEIPT
  document     : Emergency routing slip
  media        : PNG
  sha256       : f809eadf...cccc9
$ sqlite3 jobs.sqlite ".tables"
extents
jobs
$ sqlite3 jobs.sqlite "select name from jobs;"
Calibration card
```

The receipt was the anchor for the whole challenge. It listed one job and gave the SHA-256 of the printed PNG, which is what let me tell a rebuilt image from a wrong one at the very end.

Two things stood out. The `extents` table existed in the live database but was empty, and the WAL file was 28 KB of uncheckpointed frames sitting right next to the database. A WAL file holds pages that were committed but not yet folded back into the main database file, so the overwrite had almost certainly happened after the original job was committed. The original row was still in the WAL.

## Methodology

- Treat the receipt hash as the oracle. Every candidate image gets hashed and compared, so no step depends on visual guesswork.

- Rebuild the pre overwrite database by parsing the WAL frames myself and applying the committed pages over the base file, rather than trusting any tool to do it for me.

- Pull the original job row and the `extents` table out of the rebuilt database. The extents table described 24 pieces of a single blob with a sequence order.

- Extract the custom `rjPC` chunk from `PreviewCache.icns`. It was the only chunk in that container that was not a normal icns image type.

- Stitch the 24 extents back together in sequence order and check the magic bytes before decompressing anything.

- Decompress, hash, compare against the receipt, then read the flag off the resulting PNG.

## Exploitation / Solution

### Step 1: The receipt names the target image

The receipt gave the SHA-256 of the PNG that was actually printed. Everything after this point was judged against that one string. I never had to guess whether the reconstructed image was the right one, I only had to reach a matching digest.

### Step 2: The WAL still holds the old transaction

`jobs.sqlite` had been overwritten with the `Calibration card` job. The write ahead log had not been checkpointed, so the earlier transaction was still there in frame form. A WAL file is a 32 byte header followed by frames, and each frame is a 24 byte header plus one page of data. The frame header holds the page number, the database size after commit, the two WAL salt values and two checksums. Frames whose salt values match the WAL header belong to the current generation, and a frame with a non zero database size is a commit frame.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 wal_frames.py jobs.sqlite-wal
magic=0x377f0682  page_size=4096
[+] parsed WAL frames, commit frame found
```

### Step 3: Parsing the frames and rebuilding the database

I parsed the frames by hand rather than letting SQLite do it, because opening the database normally would have replayed the WAL and mixed both transactions together. Applying the committed frames over the base pages by hand gives the database exactly as it was before the overwrite.

```console
import struct

WAL_HDR, FRAME_HDR = 32, 24

data = open("jobs.sqlite-wal", "rb").read()
magic, fmt, psize = struct.unpack(">III", data[:12])
salt1, salt2 = struct.unpack(">II", data[16:24])

pages, commit = {}, None
for off in range(WAL_HDR, len(data) - FRAME_HDR, FRAME_HDR + psize):
    pgno, dbsize, fs1, fs2, fc1, fc2 = struct.unpack(">IIIIII", data[off:off + FRAME_HDR])
    if (fs1, fs2) != (salt1, salt2):
        continue                     # frame from an older WAL generation
    pages[pgno] = data[off + FRAME_HDR:off + FRAME_HDR + psize]
    if dbsize:
        commit = dbsize              # commit frame, db size after commit

base = bytearray(open("jobs.sqlite", "rb").read())
for pgno, body in pages.items():
    start = (pgno - 1) * psize
    base[start:start + psize] = body
open("jobs_rebuilt.sqlite", "wb").write(bytes(base[:commit * psize]))
print("rebuilt with", len(pages), "pages, db size", commit)
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ sqlite3 jobs_rebuilt.sqlite "select name,sha256 from jobs;"
Emergency routing slip|f809eadf...cccc9
$ sqlite3 jobs_rebuilt.sqlite "select count(*) from extents;"
24
```

Both rows were there. The emergency routing slip was the original job, and its hash matched the receipt exactly. The `Calibration card` overwrite was gone with it.

### Step 4: The extents table

The rebuilt `extents` table held 24 rows, each one a slice of a single blob with a sequence number, an offset and a length. That is a split file, and the only question was where the pieces live.

```console
(zham㉿kali)-[/media/sf_downloads]
$ sqlite3 jobs_rebuilt.sqlite ".schema extents"
CREATE TABLE extents (seq INTEGER, offset INTEGER, length INTEGER);
$ sqlite3 jobs_rebuilt.sqlite "select count(*) from extents;"
24
```

The table held 24 rows, each one a slice of a single blob with a sequence number, an offset and a length. That is a split file, and the only question was where the pieces live. The slices covered several megabytes, far more than a single PNG on its own, which told me the blob was compressed.

### Step 5: The custom chunk in PreviewCache.icns

`PreviewCache.icns` is an icon container. It is a flat sequence of chunks, each one a 4 byte type, a 4 byte big endian length that includes the 8 byte header, then the payload. Most chunks are normal icns types such as `ic07` or `ic11`. One was `rjPC`, which is not an icns type at all, and it was large enough to hold the blob.

```console
import struct

data = open("PreviewCache.icns", "rb").read()
off = 0
while off + 8 <= len(data):
    ctype = data[off:off + 4]
    clen = struct.unpack(">I", data[off + 4:off + 8])[0]
    if ctype == b"rjPC":
        payload = data[off + 8:off + clen]
        open("rjPC.bin", "wb").write(payload)
        print("rjPC chunk:", len(payload), "bytes")
    off += clen
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 icns_chunk.py
chunk types: ic07, ic08, rjPC
[-] rjPC is not an icns image type, it is the custom chunk
```

The `rjPC` chunk was the only large one in the file, and the only candidate for the blob that the extents table describes.

### Step 6: Stitching the 24 extents into an XZ archive

Concatenating the extents in sequence order produced a stream whose first bytes were the XZ magic `fd 37 7a 58 5a 00`. The order in the table was not the order in the blob, so sorting by the sequence column was the whole trick.

```console
import sqlite3, lzma, hashlib

db = sqlite3.connect("jobs_rebuilt.sqlite")
rows = db.execute("select seq, offset, length from extents order by seq").fetchall()
blob = open("rjPC.bin", "rb").read()

out = b"".join(blob[o:o + l] for _, o, l in rows)
open("payload.xz", "wb").write(out)
print("stitched, magic", out[:6].hex(), "(XZ)")

png = lzma.open("payload.xz").read()
open("emergency_routing_slip.png", "wb").write(png)
print("png sha256", hashlib.sha256(png).hexdigest())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 stitch.py
stitched, magic fd377a585a00 (XZ)
png sha256 f809eadf...cccc9
```

The digest matched the receipt. That was the proof that the rebuilt database, the custom chunk and the extents were all the right pieces and in the right order.

### Step 7: Reading the authorization off the PNG

The PNG is the emergency routing slip, and the release authorization line at the bottom is the flag. I zoomed into the text region and read it on a scaled crop, because the source resolution is low and the trailing characters are the ones that matter. The trailing `bcefef519fd5` is all valid hex, which fits the pattern of the rest of the flag and rules out a transcription slip.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 crop.py emergency_routing_slip.png 4x 320 940 760 60
$ tesseract crop.png stdout 2>/dev/null
RELEASE AUTHORIZATION: RAIJIN{18h42_1n_c4rb0n_bcefef519fd5}
```

## Flag

```
RAIJIN{18h42_1n_c4rb0n_bcefef519fd5}
```

## Lessons Learned

- A write ahead log is a time machine. When the database says the wrong thing, the frames next to it often still hold the right thing.

- Parse the WAL by hand when you need the state before an overwrite. Letting SQLite replay the log merges both transactions and hides exactly the row you want.

- A receipt with a digest is a gift. One hash turned every later decision into a check instead of a judgement call.

- Container formats hide custom chunks. One `rjPC` chunk inside an icns file held six megabytes, and no icns tool would ever have shown it. The chunk type field is the tell, `rjPC` is not an icns type.

- Always stitch split files in the stored sequence order and check the magic bytes. The container in this case was XZ, and the magic confirmed the reassembly in one line.

## References

- SQLite write ahead log format, 32 byte file header and 24 byte frame headers with the commit frame carrying the database size

- Apple icon file format, chunked `type` plus big endian length container layout

- XZ container magic bytes `fd 37 7a 58 5a 00` and the `liblzma` Python bindings

- Python `hashlib` and `sqlite3` for the rebuilt database, plus Tesseract OCR on a scaled crop of the routing slip

---
