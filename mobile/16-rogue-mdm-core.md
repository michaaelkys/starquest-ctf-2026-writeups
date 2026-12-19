[← All write-ups](../README.md)

# 16. Rogue MDM Core (Mobile Security)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Mobile Security | **Difficulty:** Medium | **Points:** 200 | **Date solved:** 2026-12-19

---

### Challenge Description

> A rogue "Enterprise MDM Agent" validates an enrollment passcode entirely in native code. Find the passcode it accepts and recover the enrollment token.

I got `rogue_mdm_core.zip` with a single APK, `RogueMDM.apk`, containing `classes.dex`, `AndroidManifest.xml`, and `lib/arm64-v8a/libmdmcore.so`.

---

### Reconnaissance

`jadx` showed almost no Java — `MainActivity` just loads a native library and declares one native method:

```java
static { System.loadLibrary("mdmcore"); }
public native String verifyEnrollment(String str);
```

So all the logic is in `libmdmcore.so` (ARM64). `strings` on it revealed the method is registered dynamically (`JNI_OnLoad` + a `RegisterNatives` block, no `Java_...` export), plus anti-analysis strings: a list of `su` paths, `/proc/self/status`, and `TracerPid:`. Those are **anti-root and anti-debug** checks — they only matter at runtime, so for a static solve I ignored them.

I disassembled the `.text` with Capstone (`objdump` on this box doesn't do AArch64). The real `verifyEnrollment` body (at `0x8a0`) does three things after the root/debugger checks:

1. **Length gate** — `strlen(input)` must be `0x10` (16 chars).
2. **S-box substitution** — `buf[i] = SBOX[input[i]]`, where `SBOX` is a 256-byte permutation at `.rodata 0xd70`.
3. **8-round XOR diffusion**, then a 16-byte compare against a hardcoded `TARGET` (`0xf40`):

```asm
; per round r, per byte j:
ldr d30,[sp,#0x40]        ; buf[0:8]
ldur d0,[sp,#0x41]        ; buf[1:9]
eor v30.8b, v0.8b, v30.8b ; buf[j] ^ buf[j+1]
eor v31.8b, v30.8b, v31.8b; ^ C[r]           ; C from rodata 0xe70 + r*0x10
...
eor v28.16b, v28.16b, v29.16b ; compare result vs TARGET @ 0xf40
```

Decoded, each round is:

```
out[j]  = buf[j] ^ buf[j+1] ^ C[r][j]      for j = 0..14
out[15] = buf[15] ^ out[0]  ^ C[r][15]
buf = out                                  ; fed back into the next round
```

with `C[r][j] = rodata[0xe70 + r*0x10 + j]`. After 8 rounds the 16 bytes must equal `TARGET`.

The key realisation: **this whole transform is invertible.** Within a round, `out[15]` depends only on `out[0]` and `buf[15]`, and every earlier `out[j]` chains to `buf[j+1]`, so I can walk each round backwards from byte 15 down to 0. Running the 8 rounds in reverse on `TARGET` gives `SBOX[input]`, and the S-box is a permutation so it inverts too.

---

### Solution

1. **Dump the tables** from `.rodata` (identity-mapped, so file offset == virtual address): the S-box at `0xd70`, the round constants at `0xe70`, and the 16-byte `TARGET` at `0xf40`.
2. **Invert the 8 rounds**, then inverse-S-box, to recover the input:

```bash
python3 solve.py libmdmcore.so
# passcode: MDM-ALPHA-SEC-26
# flag: AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}
```

The accepted passcode is **`MDM-ALPHA-SEC-26`** (16 chars, as required).

3. **Recover the flag.** Rather than just print "accepted", the native code uses the valid passcode to *derive* the enrollment token: a 58-iteration keystream loop (at `0xa9c`) mixes `input[(i-1)&0xf]` with two running counters, the S-box, and a second table at `0xd70+0x18f`, and the result is wrapped in `NewStringUTF`. I replayed that loop in Python (same script) and it emits the flag directly — no device or emulator needed.

---

### Pivots & Dead Ends

- **Tried:** reading `objdump -d` output on the `.so` → **Result:** "unsupported architecture" → **Why it failed:** the system `objdump` had no AArch64 backend → **Pivot to:** disassembling with Python Capstone (`CS_ARCH_ARM64`).
- **Tried:** treating the `su`/`TracerPid` strings as part of the key logic → **Result:** dead end → **Why it failed:** they're runtime anti-root/anti-debug gates that never touch the crypto → **Pivot to:** jumping straight to the length check + S-box + diffusion loop.

---

### Solver Script

`rogue-mdm-core/solve.py` — dumps the S-box, round constants and target from `.rodata`, inverts the 8-round diffusion to recover `MDM-ALPHA-SEC-26`, then replays the native keystream loop to print the flag.

---

### Flag

`AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}`

---

### Tools Used

- `jadx` — confirmed the logic is entirely native
- `strings` — spotted dynamic JNI registration and the anti-root/anti-debug checks
- Python + Capstone — AArch64 disassembly of `verifyEnrollment`
- `readelf -x .rodata` / Python — dumping the S-box, round constants and target
- Python — inverting the diffusion and replaying the flag keystream

---

### Key Takeaways

- When a `verifyX(String)` method is `native` and the `.so` registers it via `JNI_OnLoad`, there's no `Java_...` symbol to grep — read `JNI_OnLoad`/`RegisterNatives` or just disassemble the exported function pointers.
- A round of `out[j] = buf[j] ^ buf[j+1] ^ C` with a wrap-around on the last byte is linear and invertible; don't brute-force a 16-char key, walk the transform backwards from the target.
- Anti-debug / anti-root strings (`ptrace`, `TracerPid`, `su` paths) are a tell that the author expects dynamic analysis — which is a hint to stay **static** and rebuild the math instead.
- **SOC / Detection Angle:** On-device, a rogue MDM agent doing native passcode checks shows up as an app with `arm64` libs performing `/proc/self/status` reads and `access()` probes for `su` binaries. MDM/EMM posture tools and Play Integrity / app-vetting that flag self-`ptrace` and root-detection routines catch this class of agent.
