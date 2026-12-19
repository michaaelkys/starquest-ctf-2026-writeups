[← All write-ups](../README.md)

# 13. Covert Pixel Dispatcher (Steganography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Steganography | **Difficulty:** Medium | **Points:** 200 | **Date solved:** 2026-12-19

---

### Challenge Description
> Threat-hunting sensors on a domain server detected an unauthorized background job retrieving an employee profile image, and both the downloaded image and an intelligence summary have been provided. Analyze the image artifact alongside the intelligence report to determine the covert purpose of the retrieval and recover the verification token.

Files: `profile_avatar.png` (300x300 RGB) and `incident_intel.txt`, an incident report from reverse engineering the C2 stager. It spelled out the extraction algorithm:

```text
1. seed = CRC32 of the 13 IHDR data bytes
2. permute [(x,y) for y in range(h) for x in range(w)] with Python's random (Mersenne Twister) seeded with that value
3. channel = (x + y) % 3, take its LSB
4. first 32 bits = big-endian length L, then L bytes of zlib-compressed data
```

---

### Reconnaissance
The report said `zsteg` and linear LSB carvers find nothing, which matches a spatial permutation. No tool solves this directly, so the plan was to implement the described stager as written.

---

### Solution
1. IHDR data CRC32 → seed `0xd7fb37af`.
2. `random.seed(seed); random.shuffle(coords)` on the row-major coordinate list.
3. For each shuffled `(x, y)`, I took bit 0 of `pixel[x, y][(x+y) % 3]`.
4. First 32 bits: `L = 550`. Next 550 bytes: zlib stream. `zlib.decompress` succeeded on the first try and gave a JSON C2 config with fields like `implant`, `beacon_endpoint`, `stage2_shellcode_b64` and `operator_flag`.
5. The flag is in `operator_flag`.

---

### Pivots & Dead Ends
Solved on first approach. The length prefix decoding as a sane value (550) was the confirmation that the seed and channel logic were right.

---

### Solver Script
`covert-pixel-dispatcher/solve.py`. It needs Pillow and the standard `random.shuffle`; a different shuffle implementation gives a different order.

---

### Flag
`AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}`

---

### Tools Used
- Python 3 + Pillow: pixel access
- `zlib`, `random`: seed and shuffle, decompression

---

### Key Takeaways
- When the challenge ships an algorithm description, implement it literally. A sane length prefix is the check that you matched it.
- The `shellcode` field is a decoy; the flag was in a plain config key.
- **SOC / Detection Angle:** The anomaly is a process fetching an avatar from an unregistered mirror and then making outbound HTTPS calls. Detect it from the proxy and EDR logs, not from the image: LSB payloads like this have no file-level signature, so blocking unknown image mirrors and watching beacon intervals is the realistic control.
