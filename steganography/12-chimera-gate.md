[← All write-ups](../README.md)

# 12. Chimera Gate (Steganography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Steganography | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

---

### Challenge Description
> Egress content inspection flagged an outbound employee image upload due to abnormal transfer characteristics, and the transmitted image artifact has been submitted for inspection. Examine the provided image artifact to determine what was concealed in the transfer and recover the containment token.

One file, `badge_verification.png`: an employee badge image (AETHEL COGNITIVE SYSTEMS, "Dr. Elena Rostova", EMP-94021-ALPHA).

---

### Reconnaissance
Running `xxd | tail` showed the end of the file was not PNG data. It was ZIP structures:

```text
... weights_manifest.json PK\x01\x02 ... model_weights_slice.bin PK\x05\x06 ...
```

The file is 190,066 bytes. The PNG `IEND` chunk is at byte 43,611 and a `PK\x03\x04` local header begins at 43,619, right after IEND's CRC.

---

### Solution
1. I carved the ZIP out and listed it. No password, and three members:

```text
exfil_report.txt         2308 bytes
weights_manifest.json     673 bytes
model_weights_slice.bin 144384 bytes
```

2. `exfil_report.txt` described the technique (a "trailer polyglot") and has the flag in plain text in section 3.
3. `weights_manifest.json` is fake model metadata. `model_weights_slice.bin` has entropy 7.9986, so it is random filler. Neither contains anything else (`grep -a AJCCBC` finds the flag only in the report).

Same thing in Kali:

```bash
unzip badge_verification.png -d out && cat out/exfil_report.txt
# or: binwalk -e badge_verification.png
```

`unzip` warns about extra bytes before the archive; it still extracts.

---

### Pivots & Dead Ends
- **Tried:** checking the large `.bin` for hidden structure → **Result:** entropy 7.9986, no strings → **Why it failed:** it is random padding to make the ZIP look like model weights → **Pivot to:** reading `exfil_report.txt`, which had the flag.

---

### Flag
`AJCCBC{p0lygl0t_tr41l3r-331c8cea864a8b3fd46202c4b4137a15}`

---

### Tools Used
- xxd: spotted ZIP structures at the end of the PNG
- Python `zipfile`: carved from the `PK\x03\x04` offset
- unzip / binwalk: the one-line extraction

---

### Key Takeaways
- Always check the tail of an image. Anything after `IEND` is ignored by PNG viewers; ZIP readers look from the end of the file, so the pair work together.
- The `PK\x03\x04` signature anywhere in a non-ZIP file is worth an `unzip` attempt.
- **SOC / Detection Angle:** A DLP gateway that allows images but blocks archives should check that the file ends at `IEND` (or `FFD9` for JPEG) and compare file size against expected size for the dimensions. Alert on any magic bytes (`PK`) inside an image upload.
