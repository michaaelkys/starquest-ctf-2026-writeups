[← All write-ups](../README.md)

# 16. Rogue MDM Core (Mobile Security)

Event: ASEAN StarQuest CTF 2026 | Category: Mobile Security | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## First Look

Unzipping `rogue_mdm_core.zip` gave me `RogueMDM.apk`, which contains `classes.dex`, `AndroidManifest.xml`, and an ARM64 native library at `lib/arm64-v8a/libmdmcore.so`.

Decompiling the APK in `jadx` showed almost no Java code. `MainActivity` just loads `libmdmcore.so` and declares one native method:

```java
static { System.loadLibrary("mdmcore"); }
public native String verifyEnrollment(String str);
```

So everything interesting lives inside `libmdmcore.so`. Running `strings` on it showed no `Java_...` exported symbol (meaning the method is registered dynamically in `JNI_OnLoad` with `RegisterNatives`), along with a bunch of `su` paths, `/proc/self/status`, and `TracerPid:`. I briefly checked if those strings fed into the key logic, then realized they were just runtime anti-root and anti-debug gates I could ignore completely by sticking to static analysis.

## Reading the ARM64 Code

My first try with `objdump -d` failed with `"unsupported architecture"` because this machine's `objdump` didn't have an AArch64 backend, so I disassembled `.text` using Python Capstone (`CS_ARCH_ARM64`) instead.

Past the root and debugger checks, the real `verifyEnrollment` function at `0x8a0` runs three steps:

1. Checks that `strlen(input)` is `0x10` (16 characters).
2. Maps every character through a 256-byte S-box sitting in `.rodata` at `0xd70`: `buf[i] = SBOX[input[i]]`.
3. Runs 8 rounds of XOR mixing with round constants at `0xe70 + r*0x10`, then compares the 16 resulting bytes against `TARGET` at `0xf40`:

```asm
; per round r, per byte j:
ldr d30,[sp,#0x40]        ; buf[0:8]
ldur d0,[sp,#0x41]        ; buf[1:9]
eor v30.8b, v0.8b, v30.8b ; buf[j] ^ buf[j+1]
eor v31.8b, v30.8b, v31.8b; ^ C[r]           ; C from rodata 0xe70 + r*0x10
...
eor v28.16b, v28.16b, v29.16b ; compare result vs TARGET @ 0xf40
```

Written out cleanly, each round computes:

```text
out[j]  = buf[j] ^ buf[j+1] ^ C[r][j]      for j = 0..14
out[15] = buf[15] ^ out[0]  ^ C[r][15]
buf = out                                  ; fed back into the next round
```

where `C[r][j] = rodata[0xe70 + r*0x10 + j]`.

## Working Backwards

Every step in that loop is completely reversible. In each round, `out[15]` only depends on `out[0]` and `buf[15]`, so XORing `out[15] ^ out[0] ^ C[r][15]` immediately recovers `buf[15]`. Once you have `buf[15]`, you can walk backwards from `j = 14` down to `0` (`buf[j] = out[j] ^ buf[j+1] ^ C[r][j]`) to undo the whole round.

After undoing all 8 rounds starting from `TARGET`, you're left with `SBOX[input]`. Because the S-box is a 256-byte permutation, inverting it gives back the exact passcode.

`.rodata` is identity-mapped in this binary (file offset equals virtual address), so I dumped the S-box (`0xd70`), round constants (`0xe70`), and `TARGET` (`0xf40`) in [`rogue-mdm-core/solve.py`](rogue-mdm-core/solve.py) and ran the reverse transform.

That recovered the 16-character passcode: `MDM-ALPHA-SEC-26`.

Instead of returning a hardcoded flag string, the native library uses the valid passcode to derive the enrollment token in a 58-iteration loop (at `0xa9c`) that mixes `input[(i-1)&0xf]`, two running counters, the S-box, and another table at `0xd70 + 0x18f` before calling `NewStringUTF`. I replayed that same loop at the bottom of `solve.py`, and it printed the flag offline without needing an emulator:

```bash
python3 solve.py libmdmcore.so
# passcode: MDM-ALPHA-SEC-26
# flag: AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}
```

## Flag

`AJCCBC{jn1_sbox_ch3ck5um-7e750c1d7798b48ed0d4499c9467acaf}`

## Takeaway

When a native library packs anti-root and anti-debug strings (`su`, `TracerPid`), staying static usually saves a ton of headache. And an XOR chain like `buf[j] ^ buf[j+1] ^ C` with a wrap-around on the final byte is trivial to unwind backwards from the target once you dump the `.rodata` tables.
