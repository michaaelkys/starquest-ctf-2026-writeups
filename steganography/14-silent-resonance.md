[← All write-ups](../README.md)

# 14. Silent Resonance (Steganography)

Event: ASEAN StarQuest CTF 2026 | Category: Steganography | Difficulty: Hard | Points: 300 | Date solved: 2026-12-19

## Checking the Files

This one gives us an audio recording, `auditorium_ambient.wav`, alongside `sensor_telemetry.log` from an acoustic spectrum monitor. The log pretty much hands over the search window:

```text
Sampling Rate : 48,000 Hz, 16-bit mono PCM, 26.08 s
Band Of Interest : 18,500 Hz - 20,500 Hz (near-ultrasonic)
Burst window : +2.000 s to +24.080 s
"rapid frequency transitions between two discrete acoustic carriers"
"synchronize on standard frame preamble markers"
```

Two frequencies flipping back and forth in the near-ultrasonic range sounds like classic two-tone FSK (frequency-shift keying), where one tone means `0` and the other means `1`.

I ran an FFT over the audio in numpy and looked at the peaks above 18 kHz (you can also spot the two flat bands visually in Audacity's spectrogram view):

```text
18975 19000 19012 19025 | 19975 20000 20012 20025
```

Two super clean carriers right at 19,000 Hz and 20,000 Hz.

## Demodulating the Signal

To turn those two tones back into bits, I wrote a quick quadrature demodulator in Python ([`silent-resonance/solve.py`](silent-resonance/solve.py)):

1. Mixed the audio down against both 19,000 Hz and 20,000 Hz, smoothed each with a 48-sample moving average, and took the magnitude to get an amplitude envelope for each tone. Whichever tone was stronger at a given moment became the bit (`19 kHz = 0`, `20 kHz = 1`).
2. Checked where the combined signal energy crossed the noise floor to locate the burst. It ran from `1.9997 s` to `24.0803 s`, right on top of the log's window.
3. Measured the run lengths between tone flips to figure out the symbol speed. The shortest clean run was 959 samples, so each bit lasts 960 samples (20 ms, or 50 baud).
4. Sampled the center of every 960-sample slot, pulling out 1,104 bits.

Next I tried grouping those bits into 8-bit bytes across all 16 combinations of bit offset (`0..7`), inverted vs normal polarity, and MSB-first vs LSB-first. Fifteen of them came out as garbage, and only offset 0, non-inverted, MSB-first revealed the `AA 55` frame preamble:

```text
\xAA \x55 \x00 \x86 SEC_ALERT:AIRGAP_EXFIL|FACILITY:ALPHA_SCADA_NODE_7|CONFIDENTIAL|DATA:AJCCBC{...}
```

Here `AA 55 00` is the preamble and `0x86` (134) is the payload length, followed directly by the alert string and flag.

## The Script

The full demodulator is saved in [`silent-resonance/solve.py`](silent-resonance/solve.py) (Python 3 + numpy).

## Flag

`AJCCBC{ultr4s0n1c_c0v3rt_str34m-7b946b9a3e02bc26d15e3d8e51b28257}`

## Takeaway

Two discrete tones alternating on a spectrogram almost always mean FSK. Finding the shortest run between transitions gives you the symbol width, sampling mid-symbol avoids edge noise, and sweeping the 16 bit-alignment variants against a preamble like `AA 55` locks in the exact decode.
