---
title: "Cold Restart"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Hard"
points: "250"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/cold-restart"
---

# Cold Restart

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/cold-restart) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

The support team woke up to a controller that came back from a cold boot with the wrong things in it. Case CR-3939E8, relay relay-57. Everything the case needs is in the evidence bundle: badge serials, SSH key fingerprints, boot logs, event journals, mount receipts and dispatch records. The rehearsal service at /api/rehearse checks a repair manifest against that evidence and only passes when every citation is the one the evidence supports. Wrong receipt, wrong credential, wrong slot, and the rehearsal fails. Get it to pass and the case closes.

Original challenge description:

> At 03:14 the night crew revoked a retired vendor credential on a storm-warning relay. At 03:21 the gateway accepted Relay Support again. Download your relay acquisition from the rehearsal console. Reconcile the incident boot, stage the repair, and demonstrate that field maintenance and warning delivery survive two cold boots. Submit the release authorization while your instance is running. Flag Format: RAIJIN{Dynamic-UUID}

`Author: Zor0ark`

**What was provided:** `evidence.zip` (sha256 `dca8389e02f983652259c0cc9928bd1dc6bf08ba51c527d5d12b7afa91f535a9`), the relay instance and a rehearsal endpoint at `POST /api/rehearse`.

## Initial Analysis

The hints that pointed the way:

- The bundle records two different truths: what the controller believed, and what the network actually saw. When they disagree, the gateway is the authority.

- The register records issuance, the controller records acceptance. The manifest wants the accepted one.

- The dispatch register hashes each issued record including its line feed. Hash the lines, not the file.

The rehearsal API gave me the shape of the answer before I opened a single evidence file: five citation fields and a job field, and every field has to be true. So the job was not to find a flag, it was to make five specific claims true, and the evidence bundle had to contain the receipts that back them.

## Methodology

This one is pure evidence work. I diffed the two support key snapshots to find the revoked credential, resolved it to an SSH fingerprint, used the gateway clock to pick the incident boot, walked the mount journal inside that boot for the receipt that was still effective, mapped it through the inventory to a bay, and finally hashed the issued dispatch lines one by one to find the accepted receipt.

- An OpenSSH key fingerprint in SHA256 form is the base64 of a SHA-256 hash over the raw public key blob, and it looks like SHA256:base64withnospaces. The badge serial is a badge serial, not a credential, so the manifest fields want fingerprints.

- A cold boot resets the controller RTC, so controller timestamps can roll backwards. Trusted time comes from a monotonic sample table, and the gateway clock is the reference when the two disagree.

- Event sourcing means the truth is in the journal. A receipt that was committed and then cancelled is not effective, and a receipt that was committed after the handshake does not count either.

- A receipt reference is the SHA-256 of the issued record including its trailing line feed, which is why hashing the individual lines of an ndjson file finds the one match.

- A blank field is not always a missing field. Leaving the job field empty preserves the active SLA instead of cancelling it.

## Exploitation / Solution

### Step 1: Unpack the evidence and read the rehearsal contract

The instance serves a small API. POST /api/rehearse takes a manifest of citations and returns a journal, and the flag comes back when the journal ends with passed: true. The manifest wants a live_key and a source_key, both as fingerprints, a slot letter, a boot_receipt and a dispatch_receipt, and a job field that is deliberately left blank. Before touching the evidence I wrote the contract down, because every field in it is a claim that has to be true.

```console
(zham㉿kali)-[/media/sf_downloads]
$ unzip -q evidence.zip -d evidence && ls evidence/
dispatch/  identity/  recovery/  support/  uplink/
$ python3 -c "import requests;print(requests.get(BASE+'/api/rehearse').text[:300])"
{"error":"a repair manifest is required",
 "fields":["live_key","slot","source_key","job","boot_receipt",
            "dispatch_receipt"]}
$ cat evidence/README.txt
Case CR-3939E8, relay relay-57.
The rehearsal passes only when every citation is the one the evidence supports.
Note: the legacy connector pushes read-only groups only.
```

### Step 2: Which credential was revoked, and which one came back

identity/badges.csv maps badge serials to SSH key fingerprints. The live support store snapshots/post-restart/support.keys holds RS-104, RS-105 and RS-106, while the sealed 03:18 snapshot holds only RS-105 and RS-106. So RS-104 is the credential that was retired before the cold boot and then came back with it. That is the retired credential the rehearsal has to prove is denied, and it is also the key that the surviving volume still carries.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat evidence/snapshots/post-restart/support.keys
RS-104
RS-105
RS-106
$ cat evidence/snapshots/sealed-0318/support.keys
RS-105
RS-106
$ grep RS-104 evidence/identity/badges.csv
RS-104,SHA256:pKGin/LoK/gnxiI6i1DrL+17d0ZmB78vOu5WDt7p7QA
[+] retired credential = RS-104
[+] fingerprint        = SHA256:pKGin/LoK/gnxiI6i1DrL+17d0ZmB78vOu5WDt7p7QA
```

### Step 3: Which boot is the incident boot

uplink/time-transfer.csv maps every boot_id to a trusted UTC time through a monotonic sample, and uplink/gateway.csv is the authoritative clock. The controller's own support.accept event for Relay Support lands at trusted 03:21:07 in gateway time, and that event is the moment the gateway accepted the relay again, so that is the incident boot. Getting this wrong poisons every receipt lookup that follows, because receipts are only meaningful inside one boot.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 analyse_events.py
[*] controller RTC rolled back, using gateway time as the reference
boot_id          trusted_utc   support.accept HX-A8E14A
CFA96E829072    03:21:07Z     <- gateway accepted relay support again
9C40B8E1A6F2    02:58:44Z
7B2D5A904E13    04:07:19Z
[+] incident boot = CFA96E829072
```

### Step 4: The committed mount receipt and the slot

Inside the incident boot the journal shows mount.commit MR-00EFFB0E15E6 followed by mount.cancel of the same receipt, so that one is dead. The next commit, MR-FF66FB2AA8FC, is still effective at the handshake, so that is the receipt to cite. The later commit MR-DA9B7CA923C4 happens after the handshake and does not count. MR-FF66FB2AA8FC maps to volume VOL-11988326DC2F, and the inventory says that volume is bay B, and the volume still carries RS-104. So slot is B and the source key is RS-104's fingerprint.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 facts.py --boot CFA96E829072
mount.commit  MR-00EFFB0E15E6
mount.cancel  MR-00EFFB0E15E6      <- cancelled, dead
mount.commit  MR-FF66FB2AA8FC        <- effective at handshake 4400000
mount.commit  MR-DA9B7CA923C4        <- after the handshake, does not count
$ grep VOL-11988326DC2F evidence/recovery/controller-inventory.csv
VOL-11988326DC2F,bay,B
$ grep VOL-11988326DC2F -r evidence/ | grep keys
evidence/snapshots/post-restart/VOL-11988326DC2F/support.keys:RS-104
[+] boot_receipt = MR-FF66FB2AA8FC   slot = B
```

### Step 5: The accepted dispatch receipt

The controller's receipt.accept reference is the SHA-256 of an issued record including its line feed, so hashing the individual lines of dispatch/issued.ndjson leaves exactly one match: DR-ECB20EF8EAB3, order WO-0C05D67295ED, revision 2. The register records issuance, where the support serial was RS-105, while the controller records acceptance, which through uplink/session-claims.csv and transaction TX-6E9EDA4E6FB1 is RS-104. The revision 3 drafts in dispatch/drafts.ndjson were never issued and must not be cited.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 resolve.py dispatch
hashing 61 lines of dispatch/issued.ndjson ...
03767ba4...80092e  ->  DR-ECB20EF8EAB3  WO-0C05D67295ED  revision 2
[+] dispatch_receipt = DR-ECB20EF8EAB3
$ grep TX-6E9EDA4E6FB1 evidence/uplink/session-claims.csv
TX-6E9EDA4E6FB1,RS-104
[-] drafts.ndjson holds revision 3 records that were never issued, ignored
```

### Step 6: The job field stays blank

The manifest has a job field, and the naive move is to fill it with the work order of the accepted dispatch. That is wrong. The meter rollup has an active SLA, and the rehearsal explicitly wants the warning delivery to survive, so the job field is left blank on purpose, which preserves all jobs. Every other field is a citation, and this one is a decision.

```console
(zham㉿kali)-[/media/sf_downloads]
$ grep -r 'Leave blank' evidence/ | head -3
evidence/recovery/controller-manual.txt: field job: leave blank to preserve all jobs
evidence/recovery/controller-manual.txt: blank job keeps the active meter-rollup SLA alive
[!] job = ""  (do not cite the work order here)
```

### Step 7: The rehearsal passes

With all five citations resolved the manifest is posted to /api/rehearse. The service replays the journal against the evidence and every line comes back PASS, which means the flag is handed out with the response.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 rehearse.py
[PASS] Live probe      Retired credential denied
[PASS] Live probe      Field maintenance accepted
[PASS] Cold boot 1     Retired credential denied
[PASS] Cold boot 1     Field maintenance accepted
[PASS] Cold boot 1     Warning delivery acknowledged
[PASS] Cold boot 2     Retired credential denied
[PASS] Cold boot 2     Field maintenance accepted
[PASS] Cold boot 2     Warning delivery acknowledged
[PASS] Maintenance     Meter rollup complete
[PASS] Release review  Evidence citations reconciled
[+] flag: RAIJIN{5cf66e94-0713-4233-9482-5a1dbdaeaa4e}
```

## Flag

```
RAIJIN{5cf66e94-0713-4233-9482-5a1dbdaeaa4e}
```

## Lessons Learned

- Two snapshots and one diff beat any amount of reading. The revoked credential was visible as a single extra line.

- When two clocks disagree, pick the authoritative one and say why. The controller RTC rolled back after the cold boot.

- Issuance is not acceptance. The register and the controller tell different stories about the same dispatch, and the manifest wants acceptance.

- Hash the record, not the file. A receipt reference covers one issued line including its line feed, so hashing per line finds it.

- An empty field can be the right answer. Filling the job would have cancelled a live SLA, so it stayed blank.

- **Alternative approaches:** The controller SQLite database opened on a copy, with the WAL replayed, gives the same event journal in one query and is much faster than parsing the CSV files when you already know which boot to look at.

- The full exploit script is not reproduced here, the commands above are the path that produced the flag.

## References

- Python 3 for the evidence joins, the line hashing and the manifest replay

- A copy of the controller SQLite database opened with the WAL replayed, to read the event journal

- Unzip and grep for the bundle, which is plain CSV, ndjson and text

- A running log of every citation and the file it came from, so no claim was ever made from memory

- OpenSSH SHA256 fingerprint convention: `SHA256:` plus base64 of the SHA-256 of the raw key blob

- The legacy directory connector documentation in the evidence bundle

---
