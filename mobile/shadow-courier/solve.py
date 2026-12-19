#!/usr/bin/env python3
# Shadow Courier (DeepLinkDropper) — recover the Stage-2 telemetry vault.
# All parameters are hardcoded in Stage2Activity; no device needed.
#
# Usage: python3 solve.py vault.enc
import sys, hashlib
from Crypto.Cipher import AES

EXPECTED_TOKEN  = "CYBER-MASTER-2026"      # auth_token the deep link requires
HARDCODED_SALT  = "AJCCBC_SEC_VAULT_2026"  # salt baked into the app

# key = SHA-256(token + ":" + salt)[:16]  -> AES-128
key  = hashlib.sha256((EXPECTED_TOKEN + ":" + HARDCODED_SALT).encode()).digest()[:16]

data = open(sys.argv[1] if len(sys.argv) > 1 else "vault.enc", "rb").read()
iv, ct = data[:16], data[16:]            # file layout: IV || ciphertext
pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
pt = pt[:-pt[-1]]                         # strip PKCS5 padding
print(pt.decode())
