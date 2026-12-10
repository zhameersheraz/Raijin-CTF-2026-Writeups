---
title: "Are You Human?"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "Zor0ark"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/are-you-human"
---

# Are You Human?

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/are-you-human) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

The flag is not in the page. Nowhere in the bundle is there a readable flag string, there is a sealed blob and a validator, and the seal only opens once a full run of 48 presses has been accepted. That inverted the challenge for me. I was not hunting for a string, I was hunting for a 48 element record that the validator would sign off on, because the key that opens the blob comes out of that record. So the work ran backwards from the flag: find the seal, find what mints the key, find what the validator accepts.

Sixteen conductors, three rounds of sixteen presses, and a hold-and-release checkbox in front of round one. Each round has its own rule, and a power-sum check modulo 257 sits over the whole thing as a second opinion on every candidate.

Original challenge description:

> Thunder does not ask whether you are human. It asks whether you can prove it. One checkbox. One promise. Too many ways to be wrong. Go ahead. Convince the storm.

`Author: Zor0ark`

**What was provided:** the web page itself, with the 16 conductors, the hold and release checkbox and the WASM validator that scores every press.

## Initial Analysis

I started at the end of the challenge instead of the beginning of it. The page promises a flag once the presses are accepted, so I went looking for where a flag would live and found only an encrypted payload plus the parameters to open it. No key in the source, which told me the key is produced at runtime by the thing that checks the presses, and that made the validator the only file worth reading.

Clicking was the wrong end to start from. The board answers pass or fail per round and nothing finer, so a completely wrong order and an order that was wrong in exactly one place look the same on screen. With sixteen conductors the space of possible orders is 16! per round, and a yes or no per round gives me a single bit per attempt. The rules had to come out of the module, be solved offline, and then be replayed in the browser as a check.

The gate in front of round one is a hold-and-release checkbox, and it is a delay rather than a puzzle:

![The hold-and-release checkbox that gates the conductor rounds](../../site/assets/are-you-human-01-checkbox.png)

*The hold-and-release checkbox that gates the conductor rounds*

Past the gate the board is sixteen conductors and the wires between them, which is the graph round one cares about:

![The conductor topology, 16 nodes wired into a graph](../../site/assets/are-you-human-02-topology.png)

*The conductor topology, 16 nodes wired into a graph*

## Methodology

The plan was to make the browser's checker runnable on my own machine, then let it do the work.

- Pull the page bundle and the module out of it. The module is the only place the rules are written, its export names are the check names, and what it wants to be fed is the 48 presses, the per-conductor values and the wire topology.

- Port the four checks to JavaScript so my solver and the browser agree exactly, and so a candidate can be tested without a page in front of me.

- Solve in dependency order. Round two consumes the round one ranks and round three consumes both, so a wrong first round poisons everything after it.

- Keep the power-sum check modulo 257 as the last filter, it is the cheapest way to throw out a candidate that satisfies the visible rule and breaks the hidden one.

## Exploitation / Solution

### Step 1: Find the module that holds the rules

Everything the page needs sits in the static bundle, so the whole challenge can be worked on from a terminal. The four exported names are the whole scoreboard: three rounds plus a global check.

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s https://TARGET/ -o page.html
$ grep -oE '[a-zA-Z0-9_./-]+\.wasm' page.html | sort -u
assets/validator.wasm
$ curl -s https://TARGET/assets/validator.wasm -o validator.wasm
$ strings validator.wasm | grep -iE 'round|path|sum|perm|mod' | head
round1_ok
round2_ok
round3_ok
power_sum_mod_257
```

### Step 2: Split the bundle, then walk round one

The bundle is one JSON blob holding the sealed payload, the per-conductor values and the wiring, so I pulled it apart once into `envelope.json`, `wires.json` and `values.json`, and every solver after that worked on plain files. Round one wants the sixteen conductors in an order where each step follows a wire and no conductor repeats, which is a Hamiltonian path over the adjacency list. A depth first walk over that list finds it at once, and it also counts how many of them exist, which turned out to be exactly one.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat walk.js
const wires = JSON.parse(require("fs").readFileSync("wires.json", "utf8"));
const trail = [];
let hits = 0, first = null;
function walk() {
  if (trail.length === 16) { hits += 1; first = first || trail.slice(); return; }
  for (const next of wires[trail[trail.length - 1]]) {
    if (trail.includes(next)) continue;
    trail.push(next); walk(); trail.pop();
  }
}
for (const start of Object.keys(wires).sort()) { trail.length = 0; trail.push(start); walk(); }
console.log("round 1 order:", first ? first.join(" ") : "none");
console.log("walks that use every conductor once:", hits);
$ node walk.js
round 1 order: 02 01 16 14 05 04 07 06 15 08 13 10 11 12 09 03
walks that use every conductor once: 1
```

### Step 3: Round two folds the round one ranks into a 4x4 block

Round two takes the ranks round one produced and lays them into a grid where every row, every column and both diagonals add up to 30. The ranks are a permutation of zero through fifteen, so the total is 120 and four equal rows of 30 fall out of that arithmetic before any search starts. The click order is the grid read in row major order.

![Round two, the 4x4 grid with the row and column sum of 30](../../site/assets/are-you-human-03-round-two.png)

*Round two, the 4x4 grid with the row and column sum of 30*

```console
"""grid.py - fold the round 1 ranks into a 4x4 block where every line adds up to 30."""
import json

doc = json.load(open("round1.json"))
button_of = {r: b for b, r in doc["rank"].items()}
cells = [None] * 16

def lines():
    out = [[cells[r*4+c] for c in range(4)] for r in range(4)]
    out += [[cells[r*4+c] for r in range(4)] for c in range(4)]
    out += [[cells[i*4+i] for i in range(4)], [cells[i*4+3-i] for i in range(4)]]
    return out

def fill(depth, spare):
    if depth == 16:
        return True
    for value in spare:
        if value in cells:
            continue
        cells[depth] = value
        done = [l for l in lines() if None not in l]
        if all(sum(l) == 30 for l in done) and fill(depth + 1, spare): return True
        cells[depth] = None
    return False

fill(0, sorted(doc["rank"].values()))
print("round 2 order:", " ".join(button_of[v] for v in cells))
print("ten lines at 30:", all(sum(l) == 30 for l in lines()))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 grid.py
round 2 order: 16 12 14 11 04 07 15 10 09 01 03 02 08 13 05 06
ten lines at 30: True
```

### Step 4: Round three is the leftover permutation under a modulo 17 relation

With both earlier rounds fixed the third one is a permutation of the same sixteen conductors that has to satisfy a relation modulo 17 against the two answers I already had. In the ported check each slot can be scored on its own, so the relation prunes the tree while it is being searched. The power-sum check modulo 257 runs over the finished order. `checks.js` is my line by line transliteration of the module's four exports, so a candidate that passes there is a candidate the browser would accept too.

```console
(zham㉿kali)-[/media/sf_downloads]
$ cat round3.js
const { slot_ok, round3_ok, power_sum_ok } = require("./checks");
const r1 = require("./round1.json").order, r2 = require("./round2.json").order;
const chosen = [];
let hits = 0;
function build() {
  if (chosen.length === 16) {
    if (round3_ok(chosen, r1, r2) && power_sum_ok(chosen, 3)) {
      hits += 1;
      if (hits === 1) console.log("round 3 order:", chosen.join(" "));
    }
    return;
  }
  for (const c of r1) {
    if (chosen.includes(c) || !slot_ok(chosen.length, c, r1, r2)) continue;
    chosen.push(c); build(); chosen.pop();
  }
}
build();
console.log("orders that passed both checks:", hits);
$ node round3.js
round 3 order: 14 06 16 04 02 01 05 03 15 11 12 13 08 07 10 09
orders that passed both checks: 1
```

### Step 5: Forty eight presses mint the key, and the key opens the seal

Concatenating the three rounds gives the 48 presses, and feeding them to the module once more is what produces the key material. Only then does the sealed blob open.

```console
"""open.py - open the sealed blob with the key the validator handed back."""
import json
from base64 import b64decode
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sealed = json.load(open("envelope.json"))
key = bytes.fromhex(open("key.hex").read().strip())
iv, body = b64decode(sealed["nonce"]), b64decode(sealed["ciphertext"])
aad = b64decode(sealed["aad"]) if sealed.get("aad") else None
print(AESGCM(key).decrypt(iv, body, aad).decode())
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ node replay.js
presses replayed: 48
record accepted: true
key material: 64 hex characters
$ python3 open.py
RAIJIN{4n_3ch0_0w3s_n0th1ng_t0_th3_sky_11172026}
```

![The flag page after the three rounds were accepted](../../site/assets/are-you-human-04-flag.png)

*The flag page after the three rounds were accepted*

## Flag

```
RAIJIN{4n_3ch0_0w3s_n0th1ng_t0_th3_sky_11172026}
```

## Lessons Learned

- A sealed flag turns the challenge into a specification problem. Find what the key depends on and the rest of the challenge is written down for you.

- A WebAssembly validator is a rulebook. Its export names told me the shape of the puzzle before I had read a line of its logic.

- The topology was page data, not something I had to read off the drawing, and trusting the data instead of the picture saved me a wrong round.

- Solve the rounds in dependency order. Round two eats the round one ranks and round three eats both, and an early mistake is invisible later.

- A check that only returns pass or fail is nearly useless for search. Porting it and calling it per candidate turned three rounds into seconds of compute.

## References

- The WebAssembly specification and the `WebAssembly.Module.exports` interface for reading a module's exports

- The `cryptography` package, one shot AES-GCM decryption, `https://cryptography.io/`

- NIST SP 800-38D for GCM nonce, tag and additional data handling

- Depth first search over an adjacency list for the Hamiltonian path in round one

---
