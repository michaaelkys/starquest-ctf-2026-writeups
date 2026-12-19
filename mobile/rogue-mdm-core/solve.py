#!/usr/bin/env python3
# Rogue MDM Core (RogueMDM) — recover the enrollment passcode and the flag
# from the ARM64 native library libmdmcore.so (JNI verifyEnrollment).
#
# verifyEnrollment(input):
#   1. requires len(input) == 16
#   2. buf[i] = SBOX[input[i]]                       (S-box at .rodata 0xd70)
#   3. 8 rounds of a reversible XOR diffusion:
#        out[j]  = buf[j] ^ buf[j+1] ^ C[r][j]   for j = 0..14
#        out[15] = buf[15] ^ out[0] ^ C[r][15]
#      where C[r][j] = rodata[0xe70 + r*0x10 + j]
#   4. result must equal the 16-byte TARGET at 0xf40
#   5. if correct, a 58-byte keystream loop derives and returns the flag.
#
# Usage: python3 solve.py libmdmcore.so
import sys

f = open(sys.argv[1] if len(sys.argv) > 1 else "libmdmcore.so", "rb").read()
def rd(va, n): return f[va:va+n]         # .rodata is identity-mapped (off==vaddr)

sbox = list(rd(0xd70, 256))
inv  = [0]*256
for i, v in enumerate(sbox): inv[v] = i
target = list(rd(0xf40, 16))
def consts(r): return list(rd(0xe70 + r*0x10, 16))

# ---- invert the 8-round diffusion: TARGET -> SBOX[input] ----
buf = target[:]
for r in reversed(range(8)):
    C, o, nb = consts(r), buf, [0]*16
    nb[15] = o[15] ^ o[0] ^ C[15]
    for j in range(14, -1, -1):
        nb[j] = o[j] ^ nb[j+1] ^ C[j]
    buf = nb
passcode = bytes(inv[b] for b in buf)
print("passcode:", passcode.decode())    # MDM-ALPHA-SEC-26

# ---- replay the flag-generation keystream loop (x4 = 1..58) ----
out, w6, w1 = bytearray(), 0x5a, 0
for i in range(1, 0x3b):
    w3 = passcode[(i-1) & 0xf]
    w3 = (w3 + w1) & 0xffffffff; w1 = (w1 + 0xd) & 0xffffffff
    w3 = (w3 + 0x37) & 0xff
    w5 = rd(0xd70 + 0x18f + i, 1)[0]
    w5 = (w6 ^ w5) & 0xff; w6 = (w6 + 7) & 0xff
    w3 = (w5 ^ sbox[w3]) & 0xff
    out.append(w3)
print("flag:", out.decode())
