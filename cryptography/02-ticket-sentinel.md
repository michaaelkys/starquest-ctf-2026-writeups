[← All write-ups](../README.md)

# 02. Ticket Sentinel (Cryptography)

Event: ASEAN StarQuest CTF 2026 | Category: Cryptography | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## What We're Looking At

The challenge hands over three files from a "dispatch" service that verifies AES-128-GCM tickets:

- `dispatch_service.py`, which checks an encrypted ticket (ciphertext plus a 16-byte authentication tag). Since this is an offline challenge and we don't have the real AES key, it checks `SHA256(ciphertext || tag)` against a hardcoded `VERIFICATION_DIGEST`. If that matches, it treats the ticket as `{"action":"vault_export","scope":"master_credentials","admin":1}`, hashes `tag || b":vault_release_token"` with SHA-256 to make a keystream, and XORs it with `ENCRYPTED_VAULT_HEX` to spit out the flag.
- `gf2p128.py`, a small library implementing addition, multiplication, inverse, and powers in GF(2^128) using the exact NIST SP 800-38D polynomial (`x^128 + x^7 + x^2 + x + 1`).
- `intercepted_tickets.json`, holding two real intercepted tickets (`ticket1` and `ticket2`, each with plaintext, ciphertext, and tag) plus the `target_command` JSON I need to forge a valid ticket for.

## Spotting the Bug

Seeing `gf2p128.py` sitting right there in the folder gave away what kind of challenge this was. GF(2^128) is the exact math field AES-GCM uses to compute its authentication tags (called GHASH).

I opened `intercepted_tickets.json` and immediately saw the bug: `ticket1` and `ticket2` both share one single top-level `"nonce"` field. Reusing a nonce in AES-GCM breaks both encryption and authentication at the same time (this is the well-known "forbidden attack").

On the encryption side, AES-GCM just XORs the message with a keystream derived from the key and nonce. Same nonce means same keystream. Since `ticket1` includes both plaintext and ciphertext, XORing them hands me the keystream straight away, letting me encrypt `target_command` without knowing the AES key.

On the tag side, GHASH treats the ciphertext's 16-byte blocks `C_1..C_n` and its bit-length block `L` as coefficients of a polynomial evaluated at a secret subkey `H`, then XORs that with a one-time mask `E(K, nonce)`:

```text
GHASH(H, C) = C_1*H^(n+1) + C_2*H^n + ... + C_n*H^2 + L*H
Tag = E(K, nonce) XOR GHASH(H, C)
```

Because both tickets used the same nonce, they used the exact same `E(K, nonce)`. XORing `Tag1` and `Tag2` cancels the unknown mask right out:

```text
Tag1 XOR Tag2 = GHASH(H, C1) XOR GHASH(H, C2)
```

Both ciphertexts are 65 bytes long, so they have the same block count and length block `L` (which also cancels out). That left a single degree-6 polynomial over GF(2^128) where the secret `H` is a root:

```text
0 = (Tag1 XOR Tag2) + sum((C1_i XOR C2_i) * H^(n+1-i))
```

## Forging the Ticket

I built polynomial arithmetic (`pmod`, `pmul`, `pgcd`) and Cantor-Zassenhaus root finding on top of the provided `gf2p128.py` functions to factor that degree-6 polynomial.

My first pass failed because I put the ciphertext bit-length term in the wrong degree slot. After double-checking the GHASH layout in NIST SP 800-38D and fixing the degree bookkeeping, the root finder spat out one single candidate:

```text
H = 0x5599a99531b8bc5a00d2fdfe9bdb523c
```

With `H` recovered, getting the one-time mask from `ticket1` was one line: `E(K, nonce) = Tag1 XOR GHASH(H, C1)`.

I ran into one more quick snag when building the forged ciphertext. The intercepted tickets are 65 bytes long, while `target_command` is 64 bytes. Trimming the keystream down to 64 bytes fixed it, since GCM keystream bytes work independently position by position.

From there, I computed the matching tag `TagF = GHASH(H, Cf) XOR E(K, nonce)` and checked `SHA256(Cf || TagF)` against `VERIFICATION_DIGEST`. Exact match. Running `TagF` through the service's `SHA256(tag || b":vault_release_token")` keystream loop decrypted `ENCRYPTED_VAULT_HEX` and printed the flag.

## The Script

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

## Flag

`AJCCBC{gcm_f0rb1dd3n_gh4sh_k3y-c0df528bedafd8af5cb5a6e7cb78231b}`

## Note for Next Time

Whenever an AES-GCM challenge hands you two messages encrypted with the same nonce (or drops a `gf2p128.py` helper file in the zip), you don't need the AES key. Canceling out the shared mask turns tag forgery into a polynomial root-finding problem for `H`.
