[← All write-ups](../README.md)

# 13. Covert Pixel Dispatcher (Steganography)

Event: ASEAN StarQuest CTF 2026 | Category: Steganography | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## What We're Given

We get two files: `profile_avatar.png` (a 300x300 RGB image) and `incident_intel.txt`, a short report written after someone reverse-engineered the C2 stager that downloads this image.

The report notes that standard linear LSB tools like `zsteg` turn up nothing because the pixels are shuffled first, and then it spells out the exact extraction logic step by step:

```text
1. seed = CRC32 of the 13 IHDR data bytes
2. permute [(x,y) for y in range(h) for x in range(w)] with Python's random (Mersenne Twister) seeded with that value
3. channel = (x + y) % 3, take its LSB
4. first 32 bits = big-endian length L, then L bytes of zlib-compressed data
```

## Writing the Extractor

Since no off-the-shelf stego tool knows this custom pixel shuffle, I implemented those four steps literally in Python ([`covert-pixel-dispatcher/solve.py`](covert-pixel-dispatcher/solve.py)) using Pillow and the standard library's `random.shuffle` (using Python's built-in Mersenne Twister matters here, because any other shuffle produces a different pixel order).

Running it step by step:

1. Taking the CRC32 of the 13-byte `IHDR` chunk data gave seed `0xd7fb37af`.
2. Seeding `random.seed(seed)` and shuffling the row-major coordinate list `[(x, y) ...]` put the pixels in the stager's hidden order.
3. For each shuffled `(x, y)`, I grabbed the least significant bit (bit 0) of `pixel[x, y][(x + y) % 3]`.
4. Reading the first 32 bits as a big-endian integer gave `L = 550`, a clean sane length that confirmed the seed and channel math were right.
5. Passing the next 550 bytes into `zlib.decompress` worked on the first try and unpacked a JSON C2 config containing `implant`, `beacon_endpoint`, `stage2_shellcode_b64` (a decoy), and `operator_flag`.

The flag was sitting right inside `operator_flag`.

## The Script

The full extractor is in [`covert-pixel-dispatcher/solve.py`](covert-pixel-dispatcher/solve.py) (needs Pillow and standard library `random` + `zlib`).

## Flag

`AJCCBC{prng_p1x3l_m4tr1x-aa502a8afd103b526bf8d3f8a8a8f663}`

## Takeaway

When a challenge hands you the exact extraction spec in an intel note, implement it verbatim before overthinking it. Getting a sensible length prefix (`550`) out of the first 32 bits is an easy sanity check that your seed, shuffle, and bit order match.
