[← All write-ups](../README.md)

# 17. Stealth DRM Guard (Mobile Security)

Event: ASEAN StarQuest CTF 2026 | Category: Mobile Security | Difficulty: Hard | Points: 300 | Date solved: 2026-12-19

## Unpacking the APK

`stealth_drm_guard.zip` contains `StealthDRM.apk`, which holds `classes.dex`, `lib/x86_64/libdrmguard.so`, and a 1,952-byte blob at `assets/stage2.bin`.

Decompiling the DEX in `jadx` showed a thin Java shell calling two native functions in `libdrmguard.so`:

```java
static { System.loadLibrary("drmguard"); }
public native boolean loadSecureCore();
public native String  verifyLicense(String str);
```

I checked `strings` on `libdrmguard.so` (x86-64, so `objdump` handled it fine) and the whole two-stage pipeline fell right out:

```text
derive_drm_key          chacha20_crypt          expand 32-byte k
stage2.bin              dalvik/system/InMemoryDexClassLoader
com.ajccbc.drm.core.LicenseManager              activate
AJCCBC_DRM26            DRM_STEALTH_CORE_V2_2026_SECURE!
/proc/self/maps  frida  gum-js  gadget  linjector            ; anti-Frida
```

There was no flag hiding in the native library itself. Instead, `loadSecureCore()` derives a key (`derive_drm_key`), decrypts `assets/stage2.bin` with ChaCha20, loads the decrypted bytes straight into memory as a DEX using `InMemoryDexClassLoader`, and looks up `com.ajccbc.drm.core.LicenseManager.activate`. The `/proc/self/maps` and `frida`/`gum-js`/`gadget`/`linjector` strings are runtime anti-Frida checks, so I skipped instrumentation and rebuilt the crypto statically.

## Decrypting the Hidden DEX

Two strings gave away the ChaCha20 parameters right away: `expand 32-byte k` is ChaCha20's standard constant, and `AJCCBC_DRM26` is 12 bytes long (the nonce).

Disassembling `derive_drm_key` with `objdump -d -M intel` showed how it builds the 32-byte key from two `.rodata` blobs: `"DRM_STEALTH_CORE_V2_2026_SECURE!"` at `0x32e0` and 32 bytes at `0x3300`, mixed using a simple LCG step (`seed = 0x6a09e667`, multiplier `0x19660d`, increment `0x3c6ef35f`):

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

I unzipped the library and asset:

```bash
unzip -o StealthDRM.apk lib/x86_64/libdrmguard.so assets/stage2.bin
```

My first ChaCha20 decryption attempt gave pure garbage because I used starting counter `1` (the usual RFC 8439 default). Switching the starting counter to `0` immediately produced `dex\n035`, a valid Android DEX:

```bash
python3 solve.py libdrmguard.so stage2.bin
# [+] stage2.dex recovered (valid DEX)
```

## Cracking `LicenseManager`

Decompiling `stage2.dex` with `jadx` revealed `LicenseManager` and its final license check:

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

Those four checks solve with plain arithmetic and XOR:
- `a = 0x59AE`
- `b = 0x7315`
- `p3 = 0x862F`
- `p4 = 0x5272`

Putting them together gives the license `SEC-59AE-7315-862F-5272`. Taking the first 16 bytes of its SHA-256 hash as an AES-128-ECB key and decrypting `CIPHERTEXT` in [`stealth-drm-guard/solve.py`](stealth-drm-guard/solve.py) prints the flag (the recovered [`stage2.dex`](stealth-drm-guard/stage2.dex) and decompiled [`LicenseManager.java`](stealth-drm-guard/LicenseManager.java) are saved in that same folder):

```text
license: SEC-59AE-7315-862F-5272
flag: AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}
```

## Flag

`AJCCBC{fr1da_unh00k_gu4rd-dede786c3f19938f9c9454ad1a8dcba8}`

## Takeaway

When a native library mentions `InMemoryDexClassLoader`, find the decryption loop, dump the second-stage DEX statically, and decompile it normally in `jadx`. And whenever custom ChaCha20 code decrypts to junk, try flipping the initial block counter between `0` and `1` before second-guessing your key.
