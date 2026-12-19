#!/usr/bin/env python3
# Stealth DRM Guard (StealthDRM) — two stages, both static.
#
# Stage 1 (native libdrmguard.so):
#   - derive_drm_key() mixes two 32-byte rodata constants into a ChaCha20 key.
#   - chacha20_crypt(key, nonce="AJCCBC_DRM26", counter=0) decrypts
#     assets/stage2.bin into an in-memory DEX (dalvik InMemoryDexClassLoader).
# Stage 2 (hidden DEX class com.ajccbc.drm.core.LicenseManager):
#   - checkToken() constrains a key "SEC-XXXX-XXXX-XXXX-XXXX" (hex segments).
#   - activate() uses SHA-256(key)[:16] as an AES-128-ECB key over an embedded
#     ciphertext; the plaintext is the flag.
#
# Usage: python3 solve.py libdrmguard.so stage2.bin
import sys, struct, hashlib, itertools
from Crypto.Cipher import AES

lib    = open(sys.argv[1] if len(sys.argv) > 1 else "libdrmguard.so", "rb").read()
stage2 = open(sys.argv[2] if len(sys.argv) > 2 else "stage2.bin", "rb").read()
def rd(va, n): return lib[va:va+n]       # .rodata identity-mapped

# ---- Stage 1a: reimplement derive_drm_key (LCG-ish per-byte mixer) ----
A = rd(0x32e0, 32)   # "DRM_STEALTH_CORE_V2_2026_SECURE!"
B = rd(0x3300, 32)   # 32 random bytes
M, eax, esi, key = 0xffffffff, 0x6a09e667, 0, bytearray(32)
for i in range(32):
    eax = (eax * 0x19660d) & M
    ecx = (eax + 0x3c6ef35f) & M
    eax = B[i] ^ ecx
    ecx = (A[i] ^ esi) & M; esi = (esi + 0x1f) & M
    ecx = (ecx ^ eax) & M
    key[i] = (ecx + 0x3b) & 0xff
key = bytes(key)

# ---- Stage 1b: ChaCha20 (RFC 8439), nonce 12 bytes, counter 0 ----
def rotl(v, c): return ((v << c) | (v >> (32 - c))) & 0xffffffff
def qr(x, a, b, c, d):
    x[a]=(x[a]+x[b])&0xffffffff; x[d]=rotl(x[d]^x[a],16)
    x[c]=(x[c]+x[d])&0xffffffff; x[b]=rotl(x[b]^x[c],12)
    x[a]=(x[a]+x[b])&0xffffffff; x[d]=rotl(x[d]^x[a],8)
    x[c]=(x[c]+x[d])&0xffffffff; x[b]=rotl(x[b]^x[c],7)
def chacha(key, nonce, data, ctr=0):
    st0 = list(struct.unpack("<4I", b"expand 32-byte k") +
               struct.unpack("<8I", key) + (ctr,) + struct.unpack("<3I", nonce))
    out = bytearray()
    for off in range(0, len(data), 64):
        w = st0[:]
        for _ in range(10):
            qr(w,0,4,8,12); qr(w,1,5,9,13); qr(w,2,6,10,14); qr(w,3,7,11,15)
            qr(w,0,5,10,15); qr(w,1,6,11,12); qr(w,2,7,8,13); qr(w,3,4,9,14)
        ks = struct.pack("<16I", *[(w[i]+st0[i]) & 0xffffffff for i in range(16)])
        out += bytes(a ^ b for a, b in zip(data[off:off+64], ks))
        st0[12] = (st0[12] + 1) & 0xffffffff
    return bytes(out)

dex = chacha(key, b"AJCCBC_DRM26", stage2, 0)
assert dex[:4] == b"dex\n", "ChaCha20 decrypt failed"
open("stage2.dex", "wb").write(dex)
print("[+] stage2.dex recovered (valid DEX)")

# ---- Stage 2: solve the license-key constraints from LicenseManager ----
p1 = 0xCAFE ^ 37712          # (0xCAFE ^ p1) == 37712
p2 = 34380 - 4919            # 4919 + p2 == 34380
p3 = 57217 ^ p1              # (p3 ^ p1) == 57217
p4 = (36909 ^ 21930) - p2    # ((p4 + p2) ^ 21930) == 36909
CT = bytes(b & 0xff for b in [
    -18,-17,-96,-50,-69,-102,-19,-96,-45,-65,-22,85,43,41,-66,28,
    -105,10,-53,-2,-51,-9,-4,-127,-4,60,-90,90,55,60,102,-7,
    -60,-2,57,-120,124,79,82,-95,-13,119,86,95,10,4,110,43,
    -76,-31,-75,-63,-76,-90,-84,96,73,42,18,-103,125,-96,-120,-103])

def fmts(n): return {"%x" % n, "%X" % n, "%04x" % n, "%04X" % n}
for a, b, c, d in itertools.product(fmts(p1), fmts(p2), fmts(p3), fmts(p4)):
    lic = f"SEC-{a}-{b}-{c}-{d}"
    k = hashlib.sha256(lic.encode()).digest()[:16]
    pt = AES.new(k, AES.MODE_ECB).decrypt(CT)
    pad = pt[-1]
    if 1 <= pad <= 16 and pt[-pad:] == bytes([pad])*pad and b"AJCCBC" in pt:
        print("license:", lic)
        print("flag:", pt[:-pad].decode())
        break
