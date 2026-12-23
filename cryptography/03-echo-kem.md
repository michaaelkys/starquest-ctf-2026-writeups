[← All write-ups](../README.md)

# 03. Echo KEM (Cryptography)

Event: ASEAN StarQuest CTF 2026 | Category: Cryptography | Difficulty: Hard | Points: 300 | Date solved: 2026-12-19

## First Impressions

This challenge simulates a key exchange between remote edge sensors. We get `echo_kem.py` (a from-scratch lattice-based key encapsulation scheme called "Echo-LWE", plus its own AES-256-CTR code for encrypting the flag) and `public_data.json` (holding the public key `(A, b)`, the key-exchange ciphertext `(C1, c2)`, and `encrypted_flag`).

Reading through the parameters at the top of `echo_kem.py`, everything looked like a standard small LWE setup (`Q = 12289`, `N = 32`, `M = 40`, `L = 128` shared-secret bits) until I noticed `BIAS = 40` right next to them.

Inside `keygen()`, the secret vector `s` is generated like this:

```python
s = rng.choice([-1, 0, 1], size=N) + BIAS
```

Then it adds a small error vector `e` (entries in `{-2, ..., 2}`) to compute the public key `b = A*s + e mod Q`.

## Finding the Angle

Normally, breaking LWE is hard because `s` is picked randomly across all values mod `Q`. Here, every coordinate of `s` is just `39`, `40`, or `41`.

Because `BIAS = 40` is public, I can peel it right off the public key equation. Subtracting `40` times the row sums of `A` from `b` turns it into:

```text
b' = b - 40 * rowsum(A) mod Q = A*t + e (mod Q)
```

Now both the unknown secret `t` (entries in `{-1, 0, 1}`) and the error `e` (entries in `{-2, ..., 2}`) are tiny compared to `Q = 12289`. With only 32 secret values and 40 samples, a standard lattice attack (Kannan embedding + LLL/BKZ) can pull `(e, t)` straight out as a short vector.

## Setting Up the Lattice

First I centered `b'` into `(-Q/2, Q/2]` so the target values are signed small integers, then built the `(M + N + 1)` by `(M + N + 1)` (73x73) Kannan-embedding matrix:

```text
[ Q*I_M      0        0 ]
[ A^T        I_N      0 ]
[ b'         0        1 ]
```

In this lattice, the shortest vector that keeps `±1` in the final column is `(e, -t, ±1)`, so running lattice reduction should push the answer right to the top rows.

I ran `pip install fpylll` to get LLL and BKZ in Python, then immediately hit `ModuleNotFoundError: No module named 'cysignals'` when importing it because the prebuilt `fpylll` wheel doesn't bundle `cysignals`. Installing `cysignals` fixed that right away (also a prebuilt wheel, so no compiling).

Running `LLL.reduction()` followed by `BKZ.reduction(..., block_size=20)` was fast, and row 0 of the reduced basis already matched what I was looking for: last entry `±1`, first 40 entries all within `[-3, 3]`, and the next 32 entries all in `{-1, 0, 1}`.

I hit a quick sign mix-up when checking the candidate. Plugging `s = BIAS + t` back into `b - A*s mod Q` produced huge random-looking errors in the thousands instead of numbers `<= 2`. Lattice reduction can hand back the negated vector depending on how the embedding signs shake out, so I flipped it to `s = BIAS - t`. That time the maximum absolute error was `2`, confirming the exact secret:

```text
s = [39, 40, 41, 41, 39, 40, 41, 40, 39, 40, 39, 39, 41, 39, 40, 41,
     41, 40, 39, 40, 41, 39, 41, 39, 39, 40, 41, 41, 40, 41, 40, 40]
```

From there I fed `s` into the challenge's own `decaps(s, C1, c2)` to recover the 128-bit shared secret, hashed it with SHA-256 to get the AES-256 key, and decrypted `encrypted_flag` using `echo_kem.py`'s AES-CTR function.

## The Script

```python
import json
import numpy as np
from fpylll import IntegerMatrix, LLL, BKZ

d = json.load(open("public_data.json"))
Q, N, M, BIAS = d["params"]["q"], d["params"]["n"], d["params"]["m"], d["params"]["bias"]
A = np.array(d["public_key"]["A"], dtype=np.int64)   # M x N
b = np.array(d["public_key"]["b"], dtype=np.int64)   # M

# Subtract the known bias so the remaining secret vector t is in {-1, 0, 1}
rowsum = A.sum(axis=1) % Q
bp = (b - BIAS * rowsum) % Q
bp_c = np.where(bp > Q // 2, bp - Q, bp)              # centered target

# Build the (M + N + 1) x (M + N + 1) Kannan embedding basis
m, n = M, N
dim = m + n + 1
B = IntegerMatrix(dim, dim)
for i in range(m):
    B[i, i] = Q
for i in range(n):
    for j in range(m):
        B[m + i, j] = int(A[j, i])
    B[m + i, m + i] = 1
for j in range(m):
    B[m + n, j] = int(bp_c[j])
B[m + n, m + n] = 1

LLL.reduction(B)
BKZ.reduction(B, BKZ.Param(20))

# Scan reduced rows for small (e, t) ending in +/-1
for r in range(dim):
    row = [B[r, c] for c in range(dim)]
    last = row[-1]
    if abs(last) != 1:
        continue
    sign = last
    e = [x * sign for x in row[:m]]
    t = [x * sign for x in row[m:m + n]]
    if all(abs(x) <= 3 for x in e) and all(x in (-1, 0, 1) for x in t):
        break

# Check both BIAS + t and BIAS - t against the public key to pick the right sign
t = np.array(t)
for sign in (1, -1):
    s = BIAS + sign * t
    err = (b - A.dot(s)) % Q
    err_c = np.where(err > Q // 2, err - Q, err)
    if np.max(np.abs(err_c)) <= 3:
        break  # sign = -1 matched here
```

## Flag

`AJCCBC{lll_sh0rt_v3ct0r_lwe_brk-5a5c640312c6ee24db460c9dab89f99a}`

## Takeaway

Adding a fixed public bias to a tiny secret doesn't hide anything because you can subtract it right back out. And when lattice reduction gives you a vector whose sign might be flipped, testing both `+t` and `-t` against the public equation takes two lines and saves you from chasing sign math by hand.
