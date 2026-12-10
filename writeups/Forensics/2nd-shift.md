---
title: "2nd Shift"
ctf: "RAIJIN CTF 2026"
category: "Forensics"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/2nd-shift"
---

# 2nd Shift

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/2nd-shift) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

A relay handover that did not survive its own change process. The bundle was a pcap with three HTTP responses and a Windows security event log for the relay in question. Three questions had to be answered in order: which relay the accepted dispatch snapshot applied to, which account was still a local administrator without a retention approval, and which remote interactive logon that account produced. The answer is a triple, relay, RID and event record ID, and each part of it is a name made to point at the wrong object.

Original challenge description:

> A red team signed off its temporary access at 02:10 UTC. Sixteen minutes later, a relay accepted a remote interactive session under a familiar name. The records office attached the case brief and its evidence for RC-812. Identify the surviving administrative identity and its first qualifying logon.

`Author: Zor0ark`

**What was provided:** `exchange.pcap` with the dispatch traffic, the relay event log as EVTX, and `closeout.csv` with the handover record.

![The artwork that came with the challenge](../../site/assets/artwork/2nd-shift.png)

*The artwork that came with the challenge*

## Initial Analysis

The dispatch data travelled as gzip compressed HTTP response bodies, so the first thing was to decompress all three and look at the dispatch list. There were two revisions of RC-812 and two snapshot identifiers, and only one of them was accepted. The other snapshot was attached to a second work item, RC-817, which made it look legitimate.

The account question was the trap. The relay had four inventoried accounts, and the one whose name matched the suspicious activity, `shift.helper`, was not the account that did it. That name had been carried to a different account by two renames, and the original was deleted minutes earlier.

## Methodology

I treated the three questions as a dependency chain and did not start the third until the second was settled.

- The dispatch list had a superseded revision and an accepted one, so the accepted revision decides the relay.

- "Still an administrator" is a state question, not a name question, so only an account that was never removed from Administrators and has no retention approval counts.

- Accounts that are not on the inventory list do not count even if they are administrators.

- Logon type matters, a type 3 network logon is not an interactive logon.

- Only logons inside the minute under investigation count, a failed logon never counts.

## Exploitation / Solution

### Step 1: Decompress the dispatch bodies

The three HTTP responses in the pcap carried gzip bodies. Decompressed they held the dispatch list with the two snapshots, the work item references and the change record.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 unpack.py exchange.pcap
[+] 3 HTTP responses with gzip bodies
[+] body 1: RC-812 rev 1  snapshot df05  status superseded
[+] body 2: RC-812 rev 2  snapshot 6f94  status accepted
[+] body 3: RC-817 references snapshot df05
[+] accepted snapshot 6f94 -> relay-12, change CHG-6913
```

```console
import gzip, re

def bodies(pcap):
    raw = open(pcap, "rb").read()
    for m in re.finditer(rb"\x1f\x8b\x08.{0,1000}?\x00\x00\xff\xff", raw, re.S):
        yield gzip.decompress(m.group())

def parse_dispatch(text):
    for row in re.finditer(r"(RC-\d+)\s+rev\s+(\d+)\s+snapshot\s+([0-9a-f]+)\s+status\s+(\w+)", text):
        yield dict(zip(("rc", "rev", "snapshot", "status"), row.groups()))

accepted = [d for d in parse_dispatch(bodies("exchange.pcap")) if d["status"] == "accepted"]
```

### Step 2: The accepted snapshot names the relay

The accepted snapshot `6f94` is relay-12 under change `CHG-6913`. Snapshot `df05` is relay-07 and is the decoy, because it hangs off both the superseded revision 1 and the RC-817 entry. The Ed25519 signature over `closeout.csv` verifies, so the CHG-6913 row can be trusted.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 verify_closeout.py closeout.csv
[+] ed25519 signature on closeout.csv: VALID
[+] closeout row: CHG-6913 -> relay-12, snapshot 6f94, accepted
[+] closeout row: CHG-6902 -> relay-07, snapshot df05, superseded
[+] relay = relay-12
```

```console
from nacl.signing import VerifyKey

def verify(path, pubkey):
    data = open(path, "rb").read()
    sig, body = data.split(b"\n--SIGNATURE--\n", 1)
    VerifyKey(pubkey).verify(body, sig)
    return body.decode()

for line in verify("closeout.csv", PUBKEY).splitlines():
    if line.startswith("CHG-6913"):
        print("relay =", line.split("relay=")[1].split()[0])
```

### Step 3: Which account was still an administrator

All four inventoried accounts on relay-12 were in the local Administrators group at 01:59. The question is which one was still an administrator after the handover without a retention approval. Two were removed from the group, one was deleted outright, one was approved.

The trap is the name. The familiar name `shift.helper` belongs to RID 1347 now, not to the original RID 1214 account, and the original was deleted at 02:04:09. RID 1347 is the only account still in Administrators with no retention approval. `records.ops`, RID 1510, was added at 02:26:40 but is not inventoried, so it does not count.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 accounts.py Security.evtx
[+] RID 1214 shift.helper  deleted 02:04:09 (54810)                    -> no
[+] RID 1347 relay.cache   renamed spool.audit -> shift.helper 02:06:11 -> YES
[+] RID 1372 shift.test    removed from Administrators 02:07:37           -> no
[+] RID 1411 relay.sync    retained per closeout                        -> no
[+] RID 1510 records.ops   added 02:26:40, not inventoried               -> ignored
```

```console
INVENTORY = {1214, 1347, 1372, 1411}

def still_admin(rid, events, closeout):
    if rid not in INVENTORY:
        return False
    mine = [e for e in events if e["rid"] == rid]
    if any(e["action"] in ("remove_admin", "delete_account") for e in mine):
        return False
    return rid not in closeout["retained"] and rid not in closeout["removed"]
```

### Step 4: Which logon

For RID 1347 inside the 02:26 minute there are three candidates. The 02:25:56 logon is a failure and falls in the previous minute anyway. The 02:26:01 logon succeeds but is type 3, a network logon. The 02:26:17 logon is the first successful type 10 one, EventRecordID 54829.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 logons.py Security.evtx --rid 1347 --minute 02:26
02:25:56  4625  type 3   failed
02:26:01  4624  type 3   network logon       record 54815
02:26:17  4624  type 10  remote interactive  record 54829  <== first type 10
[+] relay.sync (54819) and shift.test (54827) also logged on type 10, other accounts
```

```console
def first_remote_interactive(events, rid, minute):
    for e in sorted(events, key=lambda x: x["time"]):
        if e["rid"] != rid or e["minute"] != minute:
            continue
        if e["id"] != 4624 or e["logon_type"] != 10:
            continue
        return e
    return None

print(first_remote_interactive(events, 1347, "02:26")["record_id"])   # 54829
```

### Step 5: Putting the triple together

The relay came from the accepted dispatch snapshot, the account from the administrator state, and the event from the logon type and the minute. All three are independent identifiers.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 assemble.py
relay        : relay-12   (accepted snapshot 6f94, CHG-6913)
rid          : 1347       (relay.cache -> spool.audit -> shift.helper)
event record : 54829      (type 10 RemoteInteractive at 02:26:17)
[+] flag: RAIJIN{relay-12_1347_54829}
```

```console
relay, rid, record = "relay-12", 1347, 54829
print(f"RAIJIN{{{relay}_{rid}_{record}}}")
```

## Flag

```
RAIJIN{relay-12_1347_54829}
```

Not submitted to the CTF site. Nothing had to be guessed at any step.

## Lessons Learned

- Account names are not identities. The name that looked guilty belonged to a different SID after two renames, and the original had been deleted four minutes earlier.

- A dispatch revision has a status, and the accepted one decides the relay.

- Signatures are only worth anything if you check them.

- Logon type is part of the question. A successful type 3 logon is not a remote interactive logon and does not answer it.

- Scope the population before you look for a needle. An account added to Administrators during the minute of the incident was real but not inventoried, so it was not a candidate.

## References

- Wireshark and tshark for the HTTP responses and the gzip bodies in the capture

- Python 3 with gzip for the dispatch list extraction

- Ed25519 signature verification for the closeout record

- Windows security event log event IDs, 4624 for a successful logon and 4625 for a failure

- Windows logon types, where type 3 is network and type 10 is RemoteInteractive

---
