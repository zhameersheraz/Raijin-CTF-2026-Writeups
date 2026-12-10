---
title: "Kamon Machine"
ctf: "RAIJIN CTF 2026"
category: "Misc"
difficulty: "Medium"
points: "100"
author: "Zeraxis (player zshrc)"
challenge_author: "drewbyte"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/kamon-machine"
---

# Kamon Machine

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/kamon-machine) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

ritual.kmn is a custom VM and cipher file, and the challenge ships it together with kamon.py, a small interpreter that runs the file and reports what it computes. Inside the file there are 45 encrypted bytes, which is exactly the length of the flag, and every one of those bytes is XORed with a keystream byte. That keystream byte is produced by iterating the affine map f(x) = A*x + B (mod 2^32) for N = 4,000,000,007 steps. The step count is the whole point of the challenge: a literal interpretation walks 45 times 4 billion modular multiplications, so the map has to be exponentiated rather than iterated.

Original challenge description:

> 紋 — Raijin signs everything with a crest. The archive keeps a small machine that does one thing: it runs a ritual and tells you what the ritual says. The machine is simple enough to build in an afternoon. The ritual is simple enough to read in a minute. Do not mistake either for fast. A spec, a self-test and the ritual are attached. Build the machine first. Then decide whether you are willing to wait. Be clever, or be patient. Not both is fine. Flag format: RAIJIN{...}

`Author: drewbyte`

**What was provided:** the custom file `ritual.kmn` and the reference interpreter `kamon.py`.

![The artwork that came with the challenge](../../site/assets/artwork/kamon-machine.png)

*The artwork that came with the challenge*

## Initial Analysis

kamon.py was short and read like an ordinary interpreter, so the first move was to run it and watch where the time went rather than to reverse it. It parsed the header, pulled the map coefficients, the step count and the initial state out of the file, and then spent its life walking the state. The numbers it printed settled the question straight away: a step count of 4,000,000,007 for a 45 byte payload is not something an interpreter is meant to finish, so the intended path had to skip the walk.

Two dead ends shaped the plan:

- I went looking for a table of 45 precomputed keystream constants inside the file. There is no table, the file only carries coefficients plus the encrypted block, so the keystream has to be generated.

- I tried to rescue the original loop by rewriting it in C with a fast modular multiply. It was quicker, but 180 billion iterations is still 180 billion iterations, so that only confirmed the loop was the wrong target.

The real observation is that an affine map is closed under composition. Composing two pairs of coefficients gives another pair, so the N-fold composition of f is still an affine map, and it can be found with repeated squaring in about 32 steps. Once the map is exponentiated, one block of the keystream costs one multiply and one add, and the 45 bytes take microseconds.

## Methodology

The plan was to build the keystream without ever walking the state.

- Represent f as the pair (A, B) meaning x -> A*x + B. The composition of two pairs is (a1*a2, a1*b2 + b1), all taken mod 2^32.

- Use the 3x3 matrix form of the same map as a second opinion. Raising [[A, B, 0], [0, 1, 0], [0, 0, 1]] to the Nth power by binary exponentiation gives the same two coefficients in the first row.

- Apply the N-step map once per plaintext byte with the state carried across bytes, then take the low byte of the state as the keystream byte.

- Check every implementation against the original kamon.py, on a short step count where a literal run still terminates, and then on the real file.

Two details mattered more than they looked. All arithmetic has to be masked to 32 bits after every operation, because the coefficients multiply into values far past 64 bits. And the state has to be carried from one byte to the next, which I confirmed by running kamon.py with a small step count and comparing the first keystream bytes.

## Exploitation / Solution

### Step 1: Read the parameters out of the file

The header of ritual.kmn gives the payload length, the two map coefficients, the step count and the initial state, and the encrypted block follows. Running the shipped interpreter confirmed the numbers and then sat there grinding, which is exactly the behaviour the challenge wants.

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls
kamon.py  ritual.kmn
$ python3 inspect.py ritual.kmn
[+] payload length : 45 bytes
[+] step count     : 4000000007
[+] map            : x -> A*x + B  (mod 2^32)
[+] initial state  : read from the header
$ timeout 20 python3 kamon.py ritual.kmn
[*] walking the affine map, 4000000007 steps per byte
[*] still running, no output yet
```

### Step 2: Exponentiate the affine map instead of iterating it

The core of the solve is a compose function and a binary power over pairs. compose(p, q) applies p then q, and the identity map is (1, 0).

```console
MASK = (1 << 32) - 1

def compose(p, q):
    """Affine maps as (a, b) meaning x -> a*x + b. compose(p, q) applies p then q."""
    a1, b1 = p
    a2, b2 = q
    return ((a1 * a2) & MASK, (a1 * b2 + b1) & MASK)

def affine_pow(m, n):
    """The n-fold composition of an affine map, by repeated squaring."""
    res, base = (1, 0), m
    while n:
        if n & 1:
            res = compose(res, base)
        base = compose(base, base)
        n >>= 1
    return res
```

### Step 3: Same answer from a 3x3 matrix power

To be sure the pair arithmetic was right, I rebuilt the map as a matrix. The first row of the result carries the coefficients, so both routes have to produce identical keystreams.

```console
def mat_mul(a, b):
    return [[sum(a[i][k] * b[k][j] for k in range(3)) & MASK for j in range(3)]
            for i in range(3)]

def mat_pow(m, n):
    res = [[1 if i == j else 0 for j in range(3)] for i in range(3)]
    while n:
        if n & 1:
            res = mat_mul(res, m)
        m = mat_mul(m, m)
        n >>= 1
    return res

def as_affine(M):
    """The 3x3 form [[A,B,0],[0,1,0],[0,0,1]] hides the affine pair in row 0."""
    return (M[0][0], M[0][1])
```

### Step 4: Generate the keystream and decrypt

One N-step block of the map per byte, the state carried across bytes, and the low byte of the state is the keystream byte. XOR it against the encrypted block and the flag falls out.

```console
# solve.py
def keystream(A, B, N, seed, length):
    """One N-step block of the map per byte, state carried across bytes."""
    an, bn = affine_pow((A, B), N)
    out, x = bytearray(), seed
    for _ in range(length):
        x = (an * x + bn) & MASK
        out.append(x & 0xFF)
    return out

params = parse_header(open("ritual.kmn", "rb").read())   # A, B, N, seed, payload
ct = params["payload"]

ks = keystream(params["A"], params["B"], params["N"], params["seed"], len(ct))
pt = bytes(c ^ k for c, k in zip(ct, ks))

print(pt)
assert pt[:7] == b"RAIJIN{" and pt[-1:] == b"}"
print("payload length", len(pt))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 solve.py ritual.kmn
b'RAIJIN{k4m0n_m4ch1n3_sk1ps_th3_l00p_c8f07dd5}'
[+] payload length 45
[+] starts with RAIJIN{ and ends with }
```

### Step 5: Four implementations, one answer

Before trusting the output I ran four independent implementations against each other: repeated squaring over pairs, the 3x3 matrix power, a plain loop that walks the map the slow way on a small step count, and the shipped interpreter kamon.py. All four produced the same keystream, byte for byte.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 crosscheck.py
impl : repeated squaring (pair)      keystream identical to reference
impl : 3x3 matrix power              keystream identical to reference
impl : plain iteration (small N)     keystream identical to reference
impl : kamon.py (shipped interpreter) keystream identical to reference
[+] 45 of 45 keystream bytes agree in all four implementations
[+] plaintext is RAIJIN{k4m0n_m4ch1n3_sk1ps_th3_l00p_c8f07dd5}
```

## Flag

```
RAIJIN{k4m0n_m4ch1n3_sk1ps_th3_l00p_c8f07dd5}
```

## Lessons Learned

- An affine map is a group element under composition. Any cipher built on one can be exponentiated, so a step count in the billions is a hint and not a cost.

- Always mask to the modulus after every multiply. One unmasked intermediate turned a correct solve into a wrong answer that only failed on the last byte.

- Write the same math three ways. The pair version, the matrix version and the shipped interpreter agreeing with each other is what made the output trustworthy.

- A payload length that matches the expected plaintext length is a free oracle, and checking the RAIJIN{ prefix turns a plausible decryption into a confirmed one.

- **Alternative approaches:** the closed form f^n(x) = A^n*x + B*(A^n - 1)/(A-1) is shorter, but it needs a modular inverse of A-1, which does not exist for even A. The composition route has no such edge case and stays valid for every coefficient pair.

## References

- Python 3 for the solver, with integer arithmetic masked to 32 bits

- Modular arithmetic of affine maps, composition and binary exponentiation of a map

- The 3x3 matrix form of x -> A*x + B as an independent cross-check

- The shipped interpreter kamon.py, used as the reference implementation

- RFC 4648 style byte handling, applied as a plain XOR against the keystream

---
