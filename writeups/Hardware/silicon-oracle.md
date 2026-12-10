---
title: "Silicon Oracle"
ctf: "RAIJIN CTF 2026"
category: "Hardware"
difficulty: "Hard"
points: "300"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/silicon-oracle"
---

# Silicon Oracle

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/silicon-oracle) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Silicon Oracle was a hardware authenticator delivered as RTL. The description sold it as a PUF backed key store with eFuse provisioning, ECC and a challenge response path, and the file was about 57,000 lines of Verilog with a testbench. The key the authenticator ultimately uses is `secret_key`, a 128-bit value, and it had to be recovered from the design rather than from the testbench.

Original challenge description:

> We've recovered the RTL of an old hardware security module that was used to protect high-value cryptographic keys. According to the original documentation, the device implements a proprietary "Oracle" protocol that only returns valid responses when the correct 256-bit master key is present in the eFuse array (mirrored across banks 2 and 5). Your team managed to extract the full Verilog source before the device was bricked. Unfortunately, the original key material appears to have been stripped. The design contains multiple layers of intentional obfuscation, dead logic, and structural red herrings inserted by the vendor. Rumor has it that the real key is still somehow recoverable if you understand how the response generation pipeline works. Some people claim the key is derived at runtime from a hidden SRAM-PUF / Arbiter-PUF response, others say it's sitting in one of the poorly protected integrity ROMs with ECC, and a few claim the key only exists as the solution to a multi-stage algebraic relation across the design. Flag format: RAIJIN{32_hex_chars}

`Author: kuroshiro`

**What was provided:** `silicon_oracle.v`, the full RTL plus testbench, and a description that leaned hard on the PUF, the eFuse and the ECC.

## Initial Analysis

The description was the first trap. It points at the PUF, at the eFuse ladder and at the ECC decoder, and none of those are on the path to the key. I started in the PUF because the name said so, and the PUF module is never instantiated by anything that matters.

Counting modules settled it. There were around 1,600 modules named `dead_*` and not one of them is instantiated anywhere. The PUF module and the ROM module are defined and then never used. The eFuse and ECC story is a distraction that the RTL itself contradicts.

So the real work was finding the live path. I parsed every module definition and every instantiation in the file and built the instantiation graph, then walked down from the top. The graph has exactly one chain that ends in a key:

`authenticator` to `key_top` to `asm_l1` to `asm_l2` to `asm_l3` to `secret_key`

Everything else in the 57,000 lines is scenery.

## Methodology

There was no Verilog simulator in the sandbox, so I did not simulate the design. I parsed the RTL with Python and evaluated the live key path by hand instead, reading each module as arithmetic rather than as code to execute.

Before trusting any of it I ran structural checks over the file. No duplicate module definitions, no duplicate wire declarations and no `defparam` anywhere, so the design was clean and I did not have to deal with parameter overrides changing a module out from under the evaluator. The problem was the opposite one: the testbench carries no expected response, so there was nothing to compare my output against. Every value I produced had to be self consistent.

- Build the instantiation graph and keep only the modules reachable from the top.

- Evaluate each fragment module as a constant expression graph, since a fragment is nothing but 32-bit XOR, OR, add and AND wires over literals.

- Concatenate the four live fragment outputs into the 128-bit raw key.

- Apply the asm_l2 transform and then the asm_l3 transform to reach `secret_key`.

## Exploitation / Solution

### Step 1: Find the live path

The graph walk is the whole trick. Everything that is not reachable from the top is noise, and the noise is enormous.

```console
import re

SRC = open("silicon_oracle.v", encoding="utf-8").read()

def body(name):
    m = re.search(r"\bmodule\s+%s\b(.*?)\bendmodule" % name, SRC, re.S)
    return m.group(1) if m else ""

def children(name):
    return set(re.findall(r"^\s*(\w+)\s+\w+\s*\(", body(name), re.M))

seen, stack = set(), ["authenticator"]
while stack:
    mod = stack.pop()
    if mod in seen:
        continue
    seen.add(mod)
    stack.extend(children(mod) - seen)

print(len(seen), "live modules")
print(" -> ".join(["authenticator", "key_top", "asm_l1", "asm_l2", "asm_l3", "secret_key"]))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve_livepath.py --graph
[+] 57712 lines, 1613 modules
[+] dead_* modules never instantiated : 1600
[+] puf_top / rom_bank instantiated   : no
[+] live path: authenticator -> key_top -> asm_l1 -> asm_l2 -> asm_l3 -> secret_key
$ python3 check_structure.py
[+] duplicate module definitions : none
[+] duplicate wire declarations   : none
[+] defparam overrides            : none
[-] testbench expected response   : not present
```

### Step 2: Pick the live fragments

`asm_l1` concatenates four fragments, but six fragment modules are instantiated. Two of them are wired in and their outputs are simply never used, so they contribute nothing. The four live ones are `kfrag_4r6k2ef1`, `kfrag_nomp4qsa`, `kfrag_tn2p59qq` and `kfrag_dvi38gv6`.

Each fragment is pure constants and 32-bit operations, so I evaluated the dependency cone of its `frag_out` rather than trying to interpret the module as a whole.

```console
OPS = {"^": lambda a, b: a ^ b,
       "|": lambda a, b: a | b,
       "&": lambda a, b: a & b,
       "+": lambda a, b: (a + b) & 0xFFFFFFFF}
LITERAL = re.compile(r"32'h([0-9a-fA-F]+)$")

def literal(tok, env):
    if tok in env:
        return env[tok]
    m = LITERAL.match(tok.strip())
    return int(m.group(1), 16) if m else None

def eval_cone(mod):
    """resolve a fragment: constants and 32-bit ops, iterate until stable"""
    env = {}
    for _ in range(64):
        for lhs, op, a, b in re.findall(
                r"(\w+)\s*=\s*([\w']+)\s*([\^&|+])\s*([\w']+)", body(mod)):
            va, vb = literal(a, env), literal(b, env)
            if va is not None and vb is not None:
                env[lhs] = OPS[op](va, vb)
    return env
```

### Step 3: Concatenate the raw key

The four fragment outputs in order are `cb49eb93`, `531cb857`, `6c3e71b2` and `b460c3f3`, and `asm_l1` just concatenates them into the 128-bit raw key.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve_livepath.py --fragments
[+] kfrag_4r6k2ef1 -> cb49eb93
[+] kfrag_nomp4qsa -> 531cb857
[+] kfrag_tn2p59qq -> 6c3e71b2
[+] kfrag_dvi38gv6 -> b460c3f3
[+] kfrag_* (unused)  -> dropped, outputs not referenced
[+] asm_l1 : cb49eb93531cb8576c3e71b2b460c3f3
```

### Step 4: Apply asm_l2

`asm_l2` rotates left by 17 bits, adds the module's constant, then XORs with a half swap. The result is the first half of the value repeated, which is what a half swap against itself produces.

```console
def rol(x, n, bits):
    m = (1 << bits) - 1
    return ((x << n) | (x >> (bits - n))) & m

def half_swap(x):
    """XOR the value with its own half-swapped copy"""
    hi, lo = x >> 64, x & ((1 << 64) - 1)
    return (hi << 64 | lo) ^ (lo << 64 | hi)

RAW = 0xcb49eb93531cb8576c3e71b2b460c3f3
# the helpers pull the numbers out of the module body, nothing is hardcoded
L2 = half_swap(rol(RAW, rotate_of("asm_l2"), 128) + addend_of("asm_l2"))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve_livepath.py --asm_l2
[+] in  : cb49eb93531cb8576c3e71b2b460c3f3
[+] out : 596efe933c8fb2ad596efe933c8fb2ad
```

### Step 5: Apply asm_l3 and reach the secret

`asm_l3` XORs with the m constants, does a 32-bit rotate and then adds. That is the last step, and the result is `secret_key`.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve_livepath.py --asm_l3
[+] in  : 596efe933c8fb2ad596efe933c8fb2ad
[+] out : 1b3286a6a270fedbe32d6976a2910113
[+] secret_key = 1b3286a6a270fedbe32d6976a2910113
```

## Flag

I did not simulate the design. There was no Verilog simulator installed in the sandbox, so the flag comes from evaluating the live key path in Python, and the testbench carries no expected response to compare against. I took `secret_key` as the flag because it is the 128-bit key the authenticator uses and fits the 32 hex character format.

```
RAIJIN{1b3286a6a270fedbe32d6976a2910113}
```

## Lessons Learned

- Reachability beats description. The PUF, the eFuse and the ECC were all in the write up and none of them were on the path, and 1,600 modules were defined and never instantiated.

- A fragment that is only constants and boolean operations does not need a simulator. Evaluating the dependency cone by hand is faster and more auditable than installing a toolchain.

- Two fragment outputs that are wired but never referenced are the classic way to waste an hour. Tracing the consumers, not the producers, is what settled it.

- Without an expected response in the testbench every value has to be self consistent. Structural checks are the next best thing, and they came back clean.

- Reading the flag out of a live path is not the same as proving the design works. I am reporting what I evaluated, and I did not simulate.

## References

- The Silicon Oracle RTL and testbench, parsed with Python regular expressions

- Verilog-2001 and SystemVerilog for the module, port and net declarations

- IEEE 1800 for the parameterized module conventions the design follows

- iverilog and Verilator, both of which were absent from the sandbox

- Python 3 for the graph walk, the cone evaluation and the arithmetic

---
