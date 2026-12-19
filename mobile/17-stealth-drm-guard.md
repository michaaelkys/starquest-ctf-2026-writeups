[← All write-ups](../README.md)

# 17. Stealth DRM Guard (Mobile Security)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Mobile Security | **Difficulty:** Hard | **Points:** 300 | **Date solved:** 2026-12-19

---

### Challenge Description

> A DRM "guard" library hides its real license logic in an encrypted second stage that only lives in memory. Defeat the guard and recover the license flag.

I got `stealth_drm_guard.zip` with a single APK, `StealthDRM.apk`, containing `classes.dex`, `lib/x86_64/libdrmguard.so`, and `assets/stage2.bin` (1952 bytes).

---

### Reconnaissance

`jadx` on the DEX showed only a thin shell:

```java
static { System.loadLibrary("drmguard"); }
public native boolean loadSecureCore();
public native String  verifyLicense(String str);
```

The real logic is in `libdrmguard.so` (x86-64, which my `objdump` handles natively). Its strings told the whole story:

```
derive_drm_key          chacha20_crypt          expand 32-byte k
stage2.bin              dalvik/system/InMemoryDexClassLoader
com.ajccbc.drm.core.LicenseManager              activate
AJCCBC_DRM26            DRM_STEALTH_CORE_V2_2026_SECURE!
/proc/self/maps  frida  gum-js  gadget  linjector            ; anti-Frida
```

So `loadSecureCore()`:
1. derives a key (`derive_drm_key`),
2. ChaCha20-decrypts `assets/stage2.bin` into a byte buffer,
3. loads it as a DEX via `InMemoryDexClassLoader` and resolves `com.ajccbc.drm.core.LicenseManager`.

And `verifyLicense()` calls `LicenseManager.activate(input)`. The `frida`/`gum-js`/`/proc/self/maps` strings are an anti-instrumentation guard — runtime only, so I ignored them and rebuilt the crypto statically.

**`expand 32-byte k`** is the ChaCha20 constant. **`AJCCBC_DRM26`** is 12 bytes — a ChaCha20 nonce. The 32-byte key comes from `derive_drm_key`, which I read from the disassembly:

```asm
mov eax, 0x6a09e667               ; seed
imul eax, eax, 0x19660d           ; per-byte LCG step
lea ecx, [rax+0x3c6ef35f]
movzx eax, [r8+rdx]   ; B[i]  (random const @ 0x3300)
xor eax, ecx
movzx ecx, [rdi+rdx]  ; A[i]  ("DRM_STEALTH_CORE_V2_2026_SECURE!" @ 0x32e0)
xor ecx, esi ; add esi,0x1f
xor ecx, eax ; add ecx,0x3b
mov [r9+rdx], cl                  ; out[i]
```

i.e. the key is a deterministic mix of the 32-byte string at `0x32e0` and 32 random bytes at `0x3300`.

---

### Solution

1. **Extract the lib and asset.**

```bash
unzip -o StealthDRM.apk lib/x86_64/libdrmguard.so assets/stage2.bin
```

2. **Rebuild `derive_drm_key`** in Python from the two `.rodata` constants, then **ChaCha20-decrypt** `stage2.bin` with `nonce = "AJCCBC_DRM26"`, counter 0. The output starts with `dex\n035` — a valid DEX:

```bash
python3 solve.py libdrmguard.so stage2.bin
# [+] stage2.dex recovered (valid DEX)
```

3. **Decompile the hidden DEX** (`jadx stage2.dex`). `LicenseManager` has the final check:

```java
public static boolean checkToken(String str) {
    String[] p = str.split("-");                 // "SEC-XXXX-XXXX-XXXX-XXXX"
    if (p.length != 5 || !p[0].equals("SEC")) return false;
    int a = parseInt(p[1],16), b = parseInt(p[2],16);
    return (0xCAFE ^ a) == 37712
        && 4919 + b == 34380
        && (parseInt(p[3],16) ^ a) == 57217
        && ((parseInt(p[4],16) + b) ^ 21930) == 36909;
}
public static String activate(String str) {       // key = SHA-256(str)[:16]
    SecretKeySpec k = new SecretKeySpec(sha256(str), 0, 16, "AES");
    return AES/ECB/PKCS5.decrypt(k, CIPHERTEXT);  // -> the flag
}
```

4. **Solve the constraints** (plain algebra) → `a=0x59AE`, `b=0x7315`, `p3=0x862F`, `p4=0x5272`, giving the license **`SEC-59AE-7315-862F-5272`**. Its SHA-256 (first 16 bytes) is the AES-128-ECB key over the embedded `CIPHERTEXT`, and the plaintext is the flag. The same `solve.py` does all of this:

```
license: SEC-59AE-7315-862F-5272
flag: AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}
```

---

### Pivots & Dead Ends

- **Tried:** ChaCha20 with the key block counter starting at 1 (RFC 8439's usual data counter) → **Result:** garbage, not a DEX → **Why it failed:** this implementation starts the counter at 0 → **Pivot to:** counter 0, which produced the `dex\n035` magic.
- **Tried:** reading the flag straight from the native lib → **Result:** nothing there → **Why it failed:** the flag only exists inside the encrypted second-stage DEX and the embedded AES ciphertext → **Pivot to:** decrypt stage2, decompile `LicenseManager`, then break its key check.

---

### Solver Script

`stealth-drm-guard/solve.py` — rebuilds `derive_drm_key`, ChaCha20-decrypts `stage2.bin` to `stage2.dex`, solves the `checkToken` constraints for the license, and AES-ECB-decrypts the embedded ciphertext to the flag. The recovered `stage2.dex` and decompiled `LicenseManager.java` are saved alongside it.

---

### Flag

`AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}`

---

### Tools Used

- `jadx` — decompiled both the outer DEX and the recovered `stage2.dex`
- `objdump -d -M intel` / `readelf -x .rodata` — x86-64 disassembly and dumping the key constants
- Python + PyCryptodome — reimplementing `derive_drm_key`, ChaCha20, and the AES-ECB decrypt
- `unzip` — extracting the native lib and `stage2.bin`

---

### Key Takeaways

- **In-memory DEX loading** (`InMemoryDexClassLoader`) is a classic mobile anti-analysis trick: the real class never touches disk. Find the decrypt routine in native code, reproduce it, and you get the hidden DEX to decompile normally.
- ChaCha20 gives itself away: the `expand 32-byte k` constant, a 32-byte key, and a 12-byte nonce (here the literal `AJCCBC_DRM26`). Watch the **starting counter** — 0 vs 1 is the difference between a DEX and noise.
- Multi-stage guards layer defenses (anti-Frida native check → encrypted DEX → arithmetic license gate → AES flag), but each layer is independently reversible when you work statically.
- **SOC / Detection Angle:** The anti-Frida routine reads `/proc/self/maps` looking for `frida`/`gum-js`/`gadget`/`linjector`. On-device defenders detect the *inverse*: injected `frida-gadget` libraries in a process's memory maps, and apps that decrypt+load DEX from `assets` at runtime (a strong malware/packer indicator in app-vetting pipelines).
