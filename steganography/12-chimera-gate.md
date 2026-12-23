[← All write-ups](../README.md)

# 12. Chimera Gate (Steganography)

Event: ASEAN StarQuest CTF 2026 | Category: Steganography | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## First Look

We get one image file, `badge_verification.png`, which looks like an employee ID badge for "Dr. Elena Rostova" (`EMP-94021-ALPHA`) at AETHEL COGNITIVE SYSTEMS.

First thing I checked was the tail of the file using `xxd badge_verification.png | tail`. Sitting right at the bottom weren't PNG bytes at all, they were ZIP directory entries:

```text
... weights_manifest.json PK\x01\x02 ... model_weights_slice.bin PK\x05\x06 ...
```

The whole file is 190,066 bytes. The PNG `IEND` chunk finishes at byte 43,611, and right after `IEND`'s CRC at byte 43,619, a `PK\x03\x04` ZIP local file header starts. PNG viewers stop reading once they see `IEND`, while ZIP tools scan backwards from the end of the file, so gluing them together works cleanly as a valid PNG and a valid ZIP at the same time.

## Pulling Out the Archive

I carved the ZIP from the `PK\x03\x04` offset with Python's `zipfile` (you can also just run `unzip` or `binwalk -e` directly on the PNG):

```bash
unzip badge_verification.png -d out && cat out/exfil_report.txt
# or: binwalk -e badge_verification.png
```

`unzip` prints a warning about extra bytes at the beginning and extracts everything fine. No password needed. Inside were three files:

```text
exfil_report.txt         2308 bytes
weights_manifest.json     673 bytes
model_weights_slice.bin 144384 bytes
```

I poked around `model_weights_slice.bin` briefly to see if anything else was tucked inside it, until an entropy check came back `7.9986` with zero readable strings. It was just random padding to look like AI model weights, and `weights_manifest.json` was matching fake metadata.

Opening `exfil_report.txt` explained the trailer polyglot trick and had the flag sitting right there in plain text in section 3 (`grep -a AJCCBC` confirmed nothing else was in the other two files).

## Flag

`AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}`

## Takeaway

Always check past `IEND` on a PNG before jumping into pixel-level stego. If you spot `PK\x03\x04` anywhere in an image, try `unzip` on it first.
