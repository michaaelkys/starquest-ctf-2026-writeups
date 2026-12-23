[← All write-ups](../README.md)

# 01. SCADA Pulse (Cryptography)

Event: ASEAN StarQuest CTF 2026 | Category: Cryptography | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## The Setup

The prompt is about a pump controller at a water treatment plant that sent a weird message right before going offline. I downloaded the two challenge files, `hydrapulse_telemetry.py` (the controller's homemade "HydraPulse" encryption code) and `telemetry_capture.json` (a capture of messages it sent), and dug in.

## First Look

I opened `hydrapulse_telemetry.py` first. The controller builds its encryption around a homemade number generator that spits out 8-byte chunks using a simple loop:

```text
next_number = (a * current_number + c) mod 2^64
```

To encrypt a message, it XORs the text with those generated numbers. The two constants `a` and `c` are supposed to be hidden in hardware, so the script doesn't include them.

Next I checked `telemetry_capture.json`. It has 5 routine sensor packets (things like `{"t":21}` and `{"p":45}`), and the file includes both the readable text and the encrypted hex for all 5 of them. Below those is 1 much longer emergency packet that is encrypted only, which is clearly where the flag lives.

## Cracking It Open

Each of the 5 routine messages is 8 bytes long, and each number the generator produces is also 8 bytes long. Since XOR works in both directions (`original XOR encrypted = key`), XORing the 5 known messages with their encrypted hex gave me 5 raw generator outputs in a row (`X0` through `X4`).

With those 5 numbers, I needed to find the secret `a` and `c`. Every step multiplies by `a` and adds `c`, so subtracting consecutive outputs cancels `+ c` out:

- `d1 = X2 - X1`
- `d2 = X3 - X2`
- `d3 = X4 - X3`

That leaves `d2 = a * d1` (mod `2^64`). To solve for `a`, you divide `d2` by `d1` in modular math, which works cleanly as long as `d1` is odd. Lucky break: `d1` was odd, so Python's `pow(d1, -1, 2**64)` solved it straight away.

I got `a = 0x5851f42d4c957f2d` (which turned out to be a well-known constant used in standard random number generators). Checking `a * d2` against `d3` matched, so I knew it was right. Plugging `a` back into `X0` and `X1` gave me `c = 0x14057b7ef767814f`.

From there, I started the generator at the last known output (`X4`), generated enough 8-byte chunks to cover the emergency packet, and XORed them together. Out came readable JSON:

```json
{"action":"emergency_shutdown","unit_id":"PUMP_STATION_07","auth_token":"AJCCBC{...}"}
```

## The Script

```python
import json

M = 1 << 64
data = json.load(open("telemetry_capture.json"))

# XOR the 5 known messages with their ciphertexts to grab 5 raw outputs
X = []
for pkt in data["routine_packets"]:
    ct = bytes.fromhex(pkt["ciphertext_hex"])
    pt = pkt["plaintext"].encode()
    raw = bytes(a ^ b for a, b in zip(ct, pt))
    X.append(int.from_bytes(raw, "little"))

# Subtract consecutive outputs so '+ c' cancels out
d1 = (X[2] - X[1]) % M
d2 = (X[3] - X[2]) % M
d3 = (X[4] - X[3]) % M

# Solve for 'a' and verify against the next difference
a = (d2 * pow(d1, -1, M)) % M
assert (a * d2 - d3) % M == 0

# Solve for 'c'
c = (X[1] - a * X[0]) % M

# Keep the generator running from X[4] and decrypt the emergency packet
ct = bytes.fromhex(data["emergency_packet"]["ciphertext_hex"])
state = X[4]
keystream = bytearray()

while len(keystream) < len(ct):
    state = (a * state + c) % M
    keystream += state.to_bytes(8, "little")

pt = bytes(x ^ y for x, y in zip(ct, keystream))
print(pt.decode())
```

## Flag

`AJCCBC{lc_prng_st4t3_r3c0v3ry-7d006fe85184fdb00350647e604acd3a}`

## Takeaway

If a challenge builds its own stream cipher on top of a basic math-loop generator (an LCG) and leaks a few known messages, you can recover the hidden constants and predict the rest of the stream.
