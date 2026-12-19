[← All write-ups](../README.md)

# 01. SCADA Pulse (Cryptography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Cryptography | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

---

### Challenge Description

> Operational technology monitors at a municipal water treatment facility captured an abnormal control transmission from a field controller shortly before it dropped offline, and the intercepted telemetry records alongside the device specification have been provided for triage. Inspect the captured telemetry stream and device logic to determine the cause of the anomaly and recover the incident verification token.

The challenge provided two files:

- `hydrapulse_telemetry.py` — a reverse-engineered cipher ("HydraPulse") from an RTU water pump controller's firmware. It is a stream cipher built from a 64-bit **Linear Congruential Generator (LCG)**:

  ```
  X_{n+1} = (a * X_n + c) mod 2^64
  ```

  The keystream is the concatenation of successive 64-bit LCG outputs (little-endian), XORed with the plaintext. The parameters `a` and `c` are **unknown** — described as "burned into hardware eFUSE registers."

- `telemetry_capture.json` — a captured telemetry stream from the infected RTU, containing:
  - 5 "routine" sensor packets, each with **both** the known plaintext (`{"t":21}`, `{"p":45}`, etc. — all exactly 8 bytes) and the matching ciphertext (also 8 bytes, hex-encoded).
  - 1 "emergency" packet — ciphertext only, much longer — which almost certainly holds the flag.

---

### Reconnaissance

- Each routine packet's plaintext and ciphertext are **both 8 bytes**, matching exactly one 64-bit LCG output. That means: `ciphertext_i XOR plaintext_i = X_i` (the raw LCG state at that point), for all 5 packets, with no unknowns.
- With 5 consecutive LCG outputs `X_0..X_4` in hand, recovering `a` and `c` is a textbook LCG-cracking problem: once you have 3+ consecutive outputs, the differences `d_i = X_{i+1} - X_i (mod 2^64)` satisfy `d_{i+1} = a * d_i (mod 2^64)`.
- Lesson for later HydraPulse-style challenges: **known-plaintext headers of fixed length are the tell** — whenever ciphertext length matches a cipher's internal block/word size exactly, XOR immediately recovers raw keystream/state.

---

### Exploitation

1. **[Local/Python]** Computed `X_i = ciphertext_i XOR plaintext_i` (as little-endian 64-bit ints) for all 5 routine packets.
2. Computed consecutive differences `d1 = X2-X1`, `d2 = X3-X2`, `d3 = X4-X3` (mod 2^64). `d1` was **odd**, so it's invertible mod 2^64 — no need to guess bits of `a`.
3. Solved `a = d2 * d1^{-1} mod 2^64` directly: `a = 0x5851f42d4c957f2d`.
   - (This is, amusingly, the exact multiplier used by the real-world PCG/`minstd`-style generators — a nice "lesson learned" for future challenges: *always check if a recovered constant is a well-known public LCG constant.*)
4. Verified `d3 == a * d2 mod 2^64` ✓, confirming `a`.
5. Derived the increment: `c = X_1 - a*X_0 mod 2^64 = 0x14057b7ef767814f`. Verified against the remaining packets.
6. Continued the LCG from the last known state (`X_4`) to generate keystream for the emergency packet, and XORed it with the emergency ciphertext.
7. The decrypted bytes were valid JSON:
   ```json
   {"action":"emergency_shutdown","unit_id":"PUMP_STATION_07","auth_token":"AJCCBC{...}"}
   ```

---

### Pivots & Dead Ends

Solved on first approach — the known-plaintext/ciphertext length match made the state recovery immediate, and the first difference happened to be odd (invertible), so no bit-by-bit LCG parameter search was needed.

---

### Solver Script

```python
import json
M = 1 << 64

d = json.load(open("telemetry_capture.json"))

X = []
for p in d["routine_packets"]:
    ct = bytes.fromhex(p["ciphertext_hex"])
    pt = p["plaintext"].encode()
    X.append(int.from_bytes(bytes(a ^ b for a, b in zip(ct, pt)), "little"))

d1 = (X[2] - X[1]) % M
d2 = (X[3] - X[2]) % M
d3 = (X[4] - X[3]) % M

a = (d2 * pow(d1, -1, M)) % M
assert (a * d2 - d3) % M == 0  # sanity check

c = (X[1] - a * X[0]) % M

ct = bytes.fromhex(d["emergency_packet"]["ciphertext_hex"])
state = X[4]
ks = bytearray()
while len(ks) < len(ct):
    state = (a * state + c) % M
    ks += state.to_bytes(8, "little")

pt = bytes(x ^ y for x, y in zip(ct, ks))
print(pt.decode())
```

---

### Flag

`AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}`

---

### Tools Used

- Python 3 (standard library only) — keystream XOR recovery, modular inverse via `pow(x, -1, m)`, LCG state replay.

---

### Key Takeaways

- An LCG with a **known modulus** and **3+ consecutive known outputs** is fully breakable: the first invertible difference gives the multiplier directly, and one more output gives the increment. No brute force needed.
- Any "custom" stream cipher built on an LCG is cryptographically broken by design, regardless of how large the modulus is — LCGs are linear and therefore solvable with linear algebra once a handful of outputs leak (via known plaintext, here).
- **SOC / Detection Angle:** A cipher like this would show a **constant, predictable statistical bias** in its keystream (e.g. failing NIST randomness tests, or low-order bits cycling with short period) — a host/network IDS tuned to detect weak PRNG-based "encryption" could flag SCADA/ICS traffic using this scheme as anomalous even without the key. Also, the firmware storing `a`/`c` in eFUSE rather than deriving them per-session is itself a design red flag worth calling out in an asset/firmware audit.
