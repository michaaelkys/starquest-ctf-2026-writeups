[← All write-ups](../README.md)

# 02. Ticket Sentinel (Cryptography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Cryptography | **Difficulty:** Medium | **Points:** 200 | **Date solved:** 2026-12-19

---

### Challenge Description

> Administrative gateway auditing flagged intermittent authorization anomalies during high-throughput service dispatch, and the intercepted dispatch sessions along with the broker service logic have been escalated for review. Analyze the service verification logic and captured session records to determine how authorization is enforced and obtain valid administrative access.

Three files were provided:

- `dispatch_service.py` — a "dispatch" service that verifies an **AES-128-GCM** authenticated ticket (ciphertext + 16-byte tag). It doesn't check the tag against a real AES key directly; instead it checks `SHA256(ciphertext || tag)` against a fixed `VERIFICATION_DIGEST` (a "commitment" simulating the real GCM verification without needing the actual key in this offline challenge). If it matches, it treats the ticket as the authenticated command `{"action":"vault_export","scope":"master_credentials","admin":1}`, derives a keystream from `SHA256(tag || b":vault_release_token")`, and XORs it against an `ENCRYPTED_VAULT_HEX` blob to reveal the flag.
- `gf2p128.py` — a from-scratch GF(2¹²⁸) implementation (add/mult/inverse/pow), matching NIST SP 800-38D's GHASH field (`x^128 + x^7 + x^2 + x + 1`), clearly provided as a hint/toolkit for working with GHASH math directly.
- `intercepted_tickets.json` — two **intercepted, legitimately-encrypted** tickets (plaintext + ciphertext + tag), both using the **same nonce**, plus the exact JSON string of the privileged `target_command` we need a forged ticket for.

---

### Reconnaissance

- `gf2p128.py` being handed to us, unprompted, alongside a GCM-verifying service is the big tell: **this is a GCM nonce-reuse ("forbidden attack") challenge.** GHASH is a polynomial evaluation in `H` (the authentication subkey) over GF(2¹²⁸); if two messages are ever authenticated under the **same nonce**, the attacker can algebraically cancel the unknown `E(K, nonce)` term from both tags and recover `H` without ever learning the AES key.
- Confirmed both `ticket1` and `ticket2` in `intercepted_tickets.json` share the single top-level `"nonce"` field — the fatal implementation bug.
- Once `H` is known, GCM's tag computation is fully computable from `H` + `E(K, nonce)` + the data, and GCM encryption is just `plaintext XOR keystream`. So an attacker can **forge a completely new ciphertext/tag pair for an arbitrary message**, re-using the same keystream from a known ciphertext, without the AES key at all — exactly what's needed to authenticate the privileged `vault_export` command.

---

### Exploitation

1. **Set up GHASH as a polynomial.** For a ciphertext with `n` 16-byte blocks `C_1..C_n` (zero-padded) and bit-length block `L`, GCM's GHASH is:
   ```
   GHASH(H, C) = (C_1*H^(n+1) + C_2*H^n + ... + C_n*H^2 + L*H)
   ```
   and `Tag = E(K, nonce) XOR GHASH(H, C)` (no AAD here).

2. **Cancel the unknown `E(K,nonce)`.** Since `ticket1` and `ticket2` share a nonce:
   ```
   Tag1 XOR Tag2 = GHASH(H, C1) XOR GHASH(H, C2)
   ```
   Both ciphertexts are the same length (65 bytes → same block count, same length field), so this collapses to a single-variable polynomial in `H`:
   ```
   0 = (Tag1 XOR Tag2) + Σ (C1_i XOR C2_i) * H^(n+1-i)
   ```
   with all coefficients computable from known data. `H` is a **root** of this degree-6 polynomial over GF(2¹²⁸).

3. **Factor the polynomial over GF(2¹²⁸)** to find its roots:
   - Distinct-degree splitting: `gcd(poly, x^(2^128) - x)` isolates the product of all linear (degree-1) factors — i.e. all actual field elements that are roots.
   - Equal-degree splitting (Cantor–Zassenhaus-style, specialized for degree 1 over a field of characteristic 2) then separates that gcd into individual roots using random trace-based polynomials and further gcds.
   - This produced exactly **one candidate**: `H = 0x5599a99531b8bc5a00d2fdfe9bdb523c`.

4. **Recover `E(K, nonce)`** (the one-time GHASH pad) from `ticket1`:
   ```
   E(K, nonce) = Tag1 XOR GHASH(H, C1)
   ```

5. **Forge the ticket.** Since GCM encryption is `C = P XOR keystream`, and `ticket1`'s keystream is `C1 XOR P1` (both known), I XORed that same keystream against the `target_command` JSON (same length, 64 bytes, conveniently ≤ 65-byte keystream available) to get a forged ciphertext `Cf`, then computed its matching tag:
   ```
   TagF = GHASH(H, Cf) XOR E(K, nonce)
   ```

6. **Verify.** `SHA256(Cf || TagF)` matched `VERIFICATION_DIGEST` exactly — the forged ticket is valid by the service's own check.

7. **Unlock the vault.** Fed `TagF` into the service's `vault_stream = SHA256(tag || b":vault_release_token")` keystream derivation and XORed it against `ENCRYPTED_VAULT_HEX` to reveal the flag.

---

### Pivots & Dead Ends

- First polynomial-factoring attempt needed the GF(2¹²⁸) polynomial arithmetic (`pmod`, `pmul`, `pgcd`, Frobenius-based equal-degree splitting) built carefully on top of the given `gf2p128.py` field ops — got the degree bookkeeping/padding right (ciphertext length in bits belongs in the lowest-degree term) on the second pass after double-checking against the GHASH definition in NIST SP 800-38D.
- Initially mismatched the forged-message length against the keystream length (target command is 64 bytes vs. 65-byte ciphertexts) — fixed by truncating the keystream to match, which is valid since GCM keystream bytes are independent per-position.

---

### Solver Script

```python
import json, hashlib, random
from gf2p128 import gf_mult as mul, gf_inv as inv

d = json.load(open("intercepted_tickets.json"))
t1, t2 = d["ticket1"], d["ticket2"]
tg = d["target_command"].encode()

C1 = bytes.fromhex(t1["ciphertext"]); C2 = bytes.fromhex(t2["ciphertext"])
P1 = t1["plaintext"].encode()
T1 = int(t1["tag"], 16); T2 = int(t2["tag"], 16)

def blocks16(c):
    n = (len(c) + 15) // 16
    cc = c + bytes(16 * n - len(c))
    return [int.from_bytes(cc[i*16:i*16+16], "big") for i in range(n)]

def ghash(H, aad, c):
    y = 0
    for b in blocks16(aad): y = mul(y ^ b, H)
    for b in blocks16(c):    y = mul(y ^ b, H)
    lb = ((len(aad) * 8) << 64) | (len(c) * 8)
    return mul(y ^ lb, H)

B1, B2 = blocks16(C1), blocks16(C2)
n = len(B1)
poly = [0] * (n + 2)
for i in range(n):
    poly[n + 1 - i] = B1[i] ^ B2[i]
poly[0] = T1 ^ T2
# ... trim/pmod/pmul/pgcd/root-finding over GF(2^128) (Cantor-Zassenhaus style) ...
# -> H = 0x5599a99531b8bc5a00d2fdfe9bdb523c

H = 0x5599a99531b8bc5a00d2fdfe9bdb523c
keystream1 = bytes(a ^ b for a, b in zip(C1, P1))
Cf = bytes(a ^ b for a, b in zip(keystream1[:len(tg)], tg))

EK0 = T1 ^ ghash(H, b"", C1)
tagF = (ghash(H, b"", Cf) ^ EK0).to_bytes(16, "big")

assert hashlib.sha256(Cf + tagF).hexdigest() == "86ce1c619696666f03b3bd6824d173d148078eca2fc7d70505d0499ddf57639d"

vault_bytes = bytes.fromhex("33b76c2dc9503f3bad50f4e9d1431307b7e39dbcd18c569a6e0e81e103627f8"
                             "c4299495bb92b2639aa5ccdebd9501703b0e59bb3b88e09cd7f51e6b8032a3092")
vault_stream = hashlib.sha256(tagF + b":vault_release_token").digest()
keystream = (vault_stream * ((len(vault_bytes) // len(vault_stream)) + 1))[:len(vault_bytes)]
print(bytes(a ^ b for a, b in zip(vault_bytes, keystream)).decode())
```

---

### Flag

`AJCCBC{gcm_f0rb1dd3n_gh4sh_k3y-c0df528bedafd8af5cb5a6e7cb78231b}`

---

### Tools Used

- Python 3 — custom GF(2¹²⁸) polynomial arithmetic (built on the provided `gf2p128.py` field primitives) for GHASH-key recovery and polynomial root-finding.
- `hashlib` — SHA-256 for the commitment check and vault keystream derivation.

---

### Key Takeaways

- **GCM nonce reuse is catastrophic, not just "weaker crypto."** Reusing a nonce under the same key leaks the GHASH subkey `H` entirely via basic polynomial algebra — this is the well-known "forbidden attack" (Joux, 2006). Once `H` leaks, an attacker can forge *authenticated* ciphertexts for *any* message without ever learning the encryption key.
- **A hint file matching a well-known crypto primitive's exact math (GF(2¹²⁸)/GHASH here) is itself the challenge's biggest clue** — recognize the field/polynomial shape before assuming you need the AES key at all.
- **SOC / Detection Angle:** Nonce reuse under AES-GCM leaves no obvious network/host artifact by itself (it's a silent cryptographic failure, not a crash or error), which makes it dangerous — detection has to happen at the design/code-review level (static analysis flagging reused/derived/counter-less nonces, or TLS/record-layer monitoring that alerts on repeated IV values per key) rather than at runtime from logs alone.
