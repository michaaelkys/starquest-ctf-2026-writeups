# Usage: python3 solve_ch3_lsb.py profile_avatar.png   (needs Pillow)
import sys, zlib, random
from PIL import Image
p = sys.argv[1]; d = open(p, 'rb').read()
i = d.find(b'IHDR'); seed = zlib.crc32(d[i+4:i+17]) & 0xffffffff   # CRC32 of 13 IHDR data bytes
im = Image.open(p).convert('RGB'); W, H = im.size; px = im.load()
co = [(x, y) for y in range(H) for x in range(W)]
random.seed(seed); random.shuffle(co)
g = (px[x, y][(x + y) % 3] & 1 for x, y in co)   # channel steered by (x+y)%3
def rd(n):
    v = 0
    for _ in range(n): v = (v << 1) | next(g)
    return v
L = rd(32)                                        # big-endian length prefix
print(zlib.decompress(bytes(rd(8) for _ in range(L))).decode())
