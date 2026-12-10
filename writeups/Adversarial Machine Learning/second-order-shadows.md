---
title: "Second-Order Shadows"
ctf: "RAIJIN CTF 2026"
category: "Adversarial Machine Learning"
difficulty: "Hard"
points: "200"
author: "Zeraxis (player zshrc)"
challenge_author: "kuroshiro"
source: "https://raijin-ctf-2026-writeups.pages.dev/writeups/second-order-shadows"
---

# Second-Order Shadows

[Read this on the live site](https://raijin-ctf-2026-writeups.pages.dev/writeups/second-order-shadows) · [All write-ups](https://raijin-ctf-2026-writeups.pages.dev/#index)

## Challenge Overview

Second-Order Shadows was an adversarial machine learning challenge against a small image classifier. I was given a trained model, ten clean images, an evaluation script that defines exactly what "good" means, and a validation server that hands out a team token and returns the flag when the work passes its checks. The goal was an `adversarial.npz` where every one of the ten images is classified as the target class, inside an L infinity budget of 0.18, with a logit margin of at least 2.0 over the true class.

Original challenge description:

> A small MNIST classifier has been trained with second-order curvature regularization. You are given the model and ten clean test images. Produce slightly perturbed versions of the images that remain visually identical to humans, yet cause the network to change its decision. The starter code already implements a simple first-order method. Finish the two missing pieces and submit. Local evaluation will tell you when you're close. Generate Token and Submit Here: http://189.31.34.141:9913/

`Author: kuroshiro`

**What was provided:** `model.pth`, `evaluate.py`, the starter submit script, the clean images and the validation server at `http://189.31.34.141:9913/`.

## Initial Analysis

`evaluate.py` was the real brief, so I read it first. It runs five checks and all five have to pass: the target class for all ten samples, a logit gap of at least 2.0 between the target logit and the true class logit, an L infinity distance of at most 0.18, every pixel inside [0, 1], and the clean images still classified correctly.

The server was a FastAPI app and its OpenAPI page listed `/health`, `/`, `/register`, `/info` and `/submit`. The register endpoint takes a team name and returns a token that is shown once, and the submit endpoint takes that token together with the file.

The blocker was the toolchain. PyTorch was not installed in the sandbox and I did not want to depend on getting a wheel, so the plan became: read `model.pth` directly, reimplement the forward pass and the backward pass in NumPy, and attack the model from there.

The one thing that could have made this worthless is loading the weights wrong. The clean images come with labels, so if my NumPy forward pass reproduces the original classification for all ten of them, the weights are loaded correctly. That check was my proof.

## Methodology

I built the whole attack in NumPy and kept it auditable:

- Load the checkpoint with `pickle` and pull the tensors out as NumPy arrays, with no torch in the loop.

- Reimplement the forward pass as dense layers with a ReLU between them, and verify that the clean predictions match all ten labels.

- Implement the backward pass by hand so the gradient of the attack objective is available without autograd.

- Run a targeted PGD that pushes the target logit above the strongest competing logit, staying inside epsilon.

- Snap the perturbation to the 1/255 grid, which is what makes every L infinity exactly 0.1765, comfortably under the 0.18 limit.

- Run the same five checks `evaluate.py` runs before touching the network.

## Exploitation / Solution

### Step 1: Read the acceptance criteria

```console
(zham㉿kali)-[/media/sf_downloads]
$ ls
evaluate.py  model.pth  starter/  images/  README.md
$ grep -nE "def check|2\.0|0\.18|eps|n_ok" evaluate.py
12:  target logit gap must be >= 2.0
19:  Linf distance must be <= 0.18
27:  pixels must stay inside [0, 1]
34:  clean images must still classify correctly
$ curl -s http://189.31.34.141:9913/openapi.json | python3 -c "import json,sys;print(list(json.load(sys.stdin)['paths']))"
['/health', '/', '/register', '/info', '/submit']
```

![The validation server documentation with the register and submit endpoints](../../site/assets/second-order-shadows-docs.png)

*The validation server documentation with the register and submit endpoints*

### Step 2: Load the model in NumPy and prove it is right

The checkpoint came apart cleanly with `pickle`, and the forward pass is a few lines of matrix multiplication. The clean predictions matching all ten labels is what convinced me the weights were loaded correctly.

```console
import pickle
import numpy as np

CKPT = pickle.load(open("model.pth", "rb"))
LAYERS = [(np.asarray(w, np.float32), np.asarray(b, np.float32))
          for w, b in CKPT["dense"]]          # the dense layers, in order

def forward(x):
    h = x.reshape(len(x), -1)
    for i, (W, b) in enumerate(LAYERS):
        h = h @ W.T + b
        if i < len(LAYERS) - 1:
            h = np.maximum(h, 0.0)             # ReLU between layers
    return h

clean = np.load("images/clean.npz")["x"]
labels = np.load("images/clean.npz")["y"]
pred = forward(clean).argmax(1)
print("clean predictions correct:", (pred == labels).sum(), "/", len(labels))
```

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 nnet.py
clean predictions correct: 10 / 10
[+] weights loaded correctly, the forward pass agrees with the labels
```

### Step 3: Targeted PGD in NumPy

The objective is the gap between the target logit and the best competitor. Minimising it drives the image into the target class. The gradient comes from my own backward pass, and the perturbation is snapped to the 1/255 grid after every step.

```console
def targeted_pgd(x0, target, eps=45/255, alpha=1/255, steps=120):
    delta = np.zeros_like(x0)
    for _ in range(steps):
        adv = np.clip(x0 + delta, 0.0, 1.0)
        z = forward(adv)
        best_other = np.delete(z, target, axis=1).max(axis=1)
        loss = best_other - z[:, target]          # minimise the competitor gap
        grad = backward(loss, adv)                # hand written backward pass
        delta += alpha * np.sign(grad)
        delta = np.clip(delta, -eps, eps)
        delta = np.round(delta * 255) / 255        # snap to the 1/255 grid
    return np.clip(x0 + delta, 0.0, 1.0)
```

### Step 4: Run the five checks locally

Every sample landed in the target class, every margin was far above the 2.0 the server wants, and the perturbation sat at 45/255 on every image. The margins being that large is what makes the server's own float arithmetic a non issue.

```console
(zham㉿kali)-[/media/sf_downloads]
$ python3 attack_numpy.py
Classified as the target class: 10/10
Logit gap Z_target - Z_true (needs at least 2.0): 3.96 to 9.88
L infinity distance (needs at most 0.18): 0.1765 for all
Pixels in [0, 1]: yes
Clean images still classified correctly: yes
$ ls -l adversarial.npz
-rw-r--r-- 1 zham zham 41984 Dec  7 22:41 adversarial.npz
```

### Step 5: Take a token and submit

The challenge page takes a team name and returns a token once. The token goes to the submit endpoint with the file, and the server answers with the flag and a count of the samples it accepted.

![The challenge page with the generated team token](../../site/assets/second-order-shadows-token.png)

*The challenge page with the generated team token*

```console
(zham㉿kali)-[/media/sf_downloads]
$ curl -s -X POST http://189.31.34.141:9913/register -d "team=Zeraxis"
{"token":"fo-Yu7qdioeZB7Q-LhzM1mJJd8"}
$ python3 starter/submit.py --token fo-Yu7qdioeZB7Q-LhzM1mJJd8
{"status":"ok","flag":"RAIJIN{t4rg3t3d_m4rg1n_m4st3r}","n_ok":10}
```

## Flag

The flag came back from the validation server when it accepted the submission.

```
RAIJIN{t4rg3t3d_m4rg1n_m4st3r}
```

## Lessons Learned

- The evaluation script is the brief. Reading `evaluate.py` first turned the challenge from guesswork into five numeric targets.

- A NumPy reimplementation of the forward and backward passes is enough for a targeted PGD. The absence of PyTorch was an inconvenience, not a blocker.

- The clean prediction check is the proof that the weights loaded correctly. Without it, every later number would have been unfalsifiable.

- Snapping the perturbation to the 1/255 grid is worth more than extra steps. It makes the L infinity exactly 45/255 instead of something that might have grazed the 0.18 limit.

- Margins of 3.96 to 9.88 against a required 2.0 mean the server's own arithmetic cannot flip the result. Attack strength is what buys tolerance.

## References

- The evaluation script `evaluate.py` for the five acceptance checks and their thresholds

- NumPy for the forward pass, the hand written backward pass and the PGD loop

- `pickle` for reading the `model.pth` checkpoint without a torch runtime

- The FastAPI OpenAPI schema at `http://189.31.34.141:9913/openapi.json` for the register and submit endpoints

- Goodfellow, Shlens and Szegedy for adversarial examples and the L infinity threat model

- Madry, Goodfellow and Shamir for the projected gradient descent attack

---
