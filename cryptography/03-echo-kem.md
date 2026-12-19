[← All write-ups](../README.md)

# 03. Echo KEM (Cryptography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Cryptography | **Difficulty:** Hard | **Points:** 300 | **Date solved:** 2026-12-19

---

### Challenge Description

> Security monitoring on an edge sensor network flagged an anomalous key exchange between remote telemetry relays, and the relevant exchange parameters and cipher module have been provided for review. Analyze the provided implementation and session artifacts to evaluate the exchange security and recover the protected transmission.

Two files were provided:

- `echo_kem.py` — a from-scratch "Echo-LWE" lattice-based (post-quantum style) Key Encapsulation Mechanism, plus a self-contained AES-256 implementation used to encrypt the flag with the derived shared secret.
  - Parameters: `Q = 12289`, `N = 32` (secret dimension), `M = 40` (number of LWE samples), `L = 128` (shared-secret bits), and critically: **`BIAS = 40`**.
  - `keygen()`: public matrix `A` (M×N, uniform mod Q); **secret key `s = rng.choice([-1,0,1], size=N) + BIAS`** — i.e. every coordinate of `s` is `39`, `40`, or `41`; small error vector `e` (entries in `{-2,...,2}`); public `b = A·s + e mod Q`.
  - `encaps()`/`decaps()`: standard LWE-based encryption of a 128-bit shared secret, bit-by-bit, via rounding around `Q/2`.
  - The shared secret is SHA-256'd into an AES-256 key, and the flag is encrypted with AES-256-CTR.
- `public_data.json` — the public key `(A, b)`, the ciphertext `(C1, c2)`, and the `encrypted_flag` (nonce + ciphertext for AES-CTR).

---

### Reconnaissance

- Normally, breaking LWE (Learning With Errors) requires recovering a secret vector that is uniformly random mod `Q` — infeasible by lattice reduction at these sizes without the error being extremely small relative to `Q`.
- Here, however, the secret isn't uniform at all: **`s = 40·𝟙 + t`, where `t ∈ {-1,0,1}^32`** — a *tiny, structured* offset from a known public constant (`BIAS = 40`). This is the classic **"biased secret" LWE weakness**: subtracting the known bias turns the problem into:
  ```
  b' = b - 40·(row sums of A) mod Q = A·t + e  (mod Q)
  ```
  which is now an LWE instance where **both the secret `t` and the error `e` are tiny** (bounded by 1 and 2 respectively). That combination is squarely in the range solvable by lattice reduction (LLL/BKZ) via a standard embedding technique — no brute force or guessing required.

---

### Exploitation

1. **[Host/Python]** Computed `b' = (b − BIAS · rowsum(A)) mod Q`, then centered each coordinate into `(−Q/2, Q/2]` to get small signed targets.

2. **Built the Kannan-embedding lattice.** For an `M×N` LWE instance, construct the `(M+N+1)×(M+N+1)` integer basis:
   ```
   [ Q·I_M      0        0 ]
   [ A^T        I_N      0 ]
   [ b'         0        1 ]
   ```
   Any lattice vector that is a ±1 combination including the last ("target") row collapses to `(e, −t, ±1)` once reduced — i.e. the **shortest vector in this lattice directly encodes the LWE error and (negated) secret**, because `t` and `e` are both tiny relative to `Q` and the lattice dimension (73).

3. **Reduced the lattice.** Installed `fpylll` (prebuilt Linux wheel — `pip install fpylll cysignals`, no system build tools needed) and ran `LLL.reduction()` followed by `BKZ.reduction(..., block_size=20)` on the embedding basis.

4. **Scanned the reduced basis rows** for one with last coordinate `±1`, first `M=40` coordinates all `|·| ≤ 3`, and next `N=32` coordinates all in `{-1,0,1}` — found on the very first row (row 0) after reduction. That gave candidate `(e, t)`.

5. **Sign-check.** Verified `s = BIAS ± t` against the public `(A,b)` by recomputing `b − A·s mod Q` and checking the result was small (bounded by ~2). The `+t` sign gave huge, uniform-looking "errors" (wrong); flipping to **`s = BIAS − t`** gave a maximum absolute error of exactly `2` — confirming the correct secret:
   ```
   s = [39, 40, 41, 41, 39, 40, 41, 40, 39, 40, 39, 39, 41, 39, 40, 41,
        41, 40, 39, 40, 41, 39, 41, 39, 39, 40, 41, 41, 40, 41, 40, 40]
   ```

6. **Decapsulated.** Ran the challenge's own `decaps(s, C1, c2)` to recover the 128-bit shared secret, derived the AES-256 key via `SHA256(shared_secret)`, and decrypted `encrypted_flag` with the challenge's AES-256-CTR implementation.

---

### Pivots & Dead Ends

- **Tried:** `s = BIAS + t` directly from the first reduced lattice row → **Result:** recovered errors were huge (thousands, not ≤2) → **Why it failed:** sign convention of the Kannan embedding produces `−t` (or `+t` depending on which embedding row coefficient ends up `+1` vs `−1` after reduction) → **Pivot to:** tested both `BIAS ± t` against the actual public key equation and picked whichever gave a small residual error — a cheap, reliable way to resolve embedding sign ambiguity without re-deriving the full embedding algebra.
- **Tried:** `fpylll` import immediately after `pip install fpylll` → **Result:** `ModuleNotFoundError: No module named 'cysignals'` → **Why:** `fpylll`'s prebuilt wheel doesn't bundle its `cysignals` dependency → **Pivot to:** `pip install cysignals` resolved it immediately (also a prebuilt wheel, no compilation needed).

---

### Solver Script

```python
import json
import numpy as np
from fpylll import IntegerMatrix, LLL, BKZ

d = json.load(open("public_data.json"))
Q, N, M, BIAS = d["params"]["q"], d["params"]["n"], d["params"]["m"], d["params"]["bias"]
A = np.array(d["public_key"]["A"], dtype=np.int64)   # M x N
b = np.array(d["public_key"]["b"], dtype=np.int64)   # M

rowsum = A.sum(axis=1) % Q
bp = (b - BIAS * rowsum) % Q
bp_c = np.where(bp > Q // 2, bp - Q, bp)              # centered target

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

t = np.array(t)
for sign in (1, -1):
    s = BIAS + sign * t
    err = (b - A.dot(s)) % Q
    err_c = np.where(err > Q // 2, err - Q, err)
    if np.max(np.abs(err_c)) <= 3:
        break  # this `s` (sign = -1 in this instance) is correct
```

---

### Flag

`AJCCBC{lll_sh0rt_v3ct0r_lwe_brk-5a5c640312c6ee24db460c9dab89f99a}`

---

### Tools Used

- `fpylll` + `cysignals` (installed via `pip`, prebuilt wheels) — LLL and BKZ lattice basis reduction.
- NumPy — matrix/vector arithmetic for the LWE equations.
- Python 3 standard library — flag decryption using the challenge's own `echo_kem.py` routines.

---

### Key Takeaways

- **A "hardware-biased" secret key is a secret-key-recovery vulnerability, not a cosmetic detail.** Shifting a supposedly-uniform LWE secret by a fixed, public constant (`BIAS`) collapses the search space from "uniform mod Q" to "tiny ternary vector" — turning a theoretically hard lattice problem into one trivially solvable by LLL/BKZ.
- **Lattice attacks via the Kannan embedding are the go-to tool whenever both the LWE secret and the error are small relative to the modulus and lattice dimension.** `fpylll` makes this practical from Python with no manual reduction math needed — just build the right embedding basis.
- When an embedded/recovered vector's sign is ambiguous (common with Kannan embeddings), the cheapest fix is often to **just test both signs against the original public equation** rather than re-deriving which embedding row contributed the `+1`/`−1`.
- **SOC / Detection Angle:** This class of flaw (a hardware sensor/manufacturing "DC bias" leaking into a cryptographic secret) is not something a network or host monitor can catch at runtime — it's a design-time/code-review and supply-chain issue. The practical detection angle is a **crypto implementation review**: any time a "random" secret is generated by adding noise to a *known, published, or otherwise predictable* baseline value, that baseline must be treated as **public knowledge available to the attacker**, and the real entropy is only in the noise term.
