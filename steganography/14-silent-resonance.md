[← All write-ups](../README.md)

# 14. Silent Resonance (Steganography)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Steganography | **Difficulty:** Hard | **Points:** 300 | **Date solved:** 2026-12-19

---

### Challenge Description
> Facility environmental sensors logged irregular acoustic telemetry during an off-hours maintenance window, and the recorded audio capture with its accompanying sensor log has been escalated for analysis. Inspect the audio capture and sensor log to determine what anomaly occurred during the window and recover the verification token.

Files: `auditorium_ambient.wav` and `sensor_telemetry.log`. The log is an "acoustic spectrum monitor" report:

```text
Sampling Rate : 48,000 Hz, 16-bit mono PCM, 26.08 s
Band Of Interest : 18,500 Hz - 20,500 Hz (near-ultrasonic)
Burst window : +2.000 s to +24.080 s
"rapid frequency transitions between two discrete acoustic carriers"
"synchronize on standard frame preamble markers"
```

---

### Reconnaissance
The log said what to look for: two carriers in 18.5-20.5 kHz, active from 2.0 s to 24.08 s. That is a two-tone FSK description. I took the FFT of the whole file and kept the peaks above 18 kHz:

```text
18975 19000 19012 19025 | 19975 20000 20012 20025
```

Two clean carriers at 19,000 Hz and 20,000 Hz.

---

### Solution
1. I mixed the signal down by each carrier, low-passed it with a 48-sample moving average, and took the magnitude. That gave one envelope per carrier. Whichever was larger at a given moment was the current bit (19 kHz = 0, 20 kHz = 1).
2. I thresholded the combined energy to find the burst. It matched the log: 1.9997 s to 24.0803 s.
3. I measured run lengths between tone flips. The minimum clean run was 959 samples, so one symbol is 960 samples (20 ms, 50 baud).
4. I sampled the middle of each 960-sample slot. That gave 1,104 bits.
5. I read the bits as 8-bit bytes, MSB first, with no offset and no inversion:

```text
\xAA \x55 \x00 \x86 SEC_ALERT:AIRGAP_EXFIL|FACILITY:ALPHA_SCADA_NODE_7|CONFIDENTIAL|DATA:AJCCBC{...}
```

`AA 55 00` is the preamble and `0x86` (134) is the payload length.

---

### Pivots & Dead Ends
- **Tried:** the other 7 bit offsets, bit-inverted, and LSB-first decodes → **Result:** garbage → **Why it failed:** only offset 0, non-inverted, MSB-first matches the `AA 55` preamble → **Pivot to:** none needed, the first offset that had the preamble was correct.

---

### Solver Script
`silent-resonance/solve.py`

---

### Flag
`AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}`

---

### Tools Used
- Python 3 + numpy: FFT and the quadrature demodulator
- Audacity (optional): Spectrogram view to see the two tones by eye

---

### Key Takeaways
- Two tones stepping on a spectrogram means FSK. Find the symbol rate from the shortest run, then sample mid-symbol.
- Check the alignment against the preamble before trusting the decode. Only one of 16 variants matched `AA 55`.
- **SOC / Detection Angle:** Air-gapped hosts should not emit or record near-ultrasonic audio. Detect it with spectrum monitoring in the 17-22 kHz band on room mics, and with EDR alerts for processes opening audio devices on machines that have no business doing so.
