[← All write-ups](../README.md)

# 15. Shadow Courier (Mobile Security)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Mobile Security | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

---

### Challenge Description

> A compromised "authenticator" app is suspected of dropping a second-stage payload when it receives a crafted deep link. Recover the telemetry vault it hides.

I got `shadow_courier.zip` containing a single APK, `DeepLinkDropper.apk`. Unzipping it showed `classes.dex`, `resources.arsc`, and `assets/vault.enc` (384 bytes).

---

### Reconnaissance

I decompiled the DEX with `jadx` and read the manifest. `MainActivity` just logs a line. The interesting one is `Stage2Activity`, which is `exported` and registered for a custom deep link:

```xml
<data android:scheme="cyberauth" android:host="stage2" android:path="/unlock"/>
```

`Stage2Activity.handleDeepLink()` validates the incoming URI and two query params, then calls `unlockVault()`:

```java
private static final String EXPECTED_ACTION = "decrypt";
private static final String EXPECTED_TOKEN  = "CYBER-MASTER-2026";
private static final String HARDCODED_SALT  = "AJCCBC_SEC_VAULT_2026";
// requires cyberauth://stage2/unlock?auth_token=CYBER-MASTER-2026&action=decrypt
```

`unlockVault()` is the whole challenge, and every input is hardcoded:

```java
byte[] key = Arrays.copyOfRange(
    MessageDigest.getInstance("SHA-256")
        .digest((str + ":" + HARDCODED_SALT).getBytes(UTF_8)), 0, 16);   // AES-128 key
byte[] file = read("vault.enc");
byte[] iv   = Arrays.copyOfRange(file, 0, 16);     // IV = first 16 bytes
byte[] ct   = Arrays.copyOfRange(file, 16, len);   // ciphertext = the rest
Cipher c = Cipher.getInstance("AES/CBC/PKCS5Padding");
c.init(DECRYPT_MODE, new SecretKeySpec(key, "AES"), new IvParameterSpec(iv));
// plaintext printed to logcat
```

The anomaly: there is nothing device-specific here. `str` is just the deep-link `auth_token`, which the code already fixes to `CYBER-MASTER-2026`. So the key is fully determined and I can decrypt `vault.enc` offline without ever launching the app.

---

### Solution

1. **Extract the asset.**

```bash
unzip -o DeepLinkDropper.apk assets/vault.enc
```

2. **Reproduce the key derivation and decrypt.** `key = SHA-256("CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026")[:16]`, then AES-128-CBC with the IV sitting in the first 16 bytes of the file:

```bash
python3 solve.py vault.enc
```

Output (the decrypted telemetry vault):

```json
{
  "status": "unlocked",
  "build": "stage2_release_v1.0.4",
  "telemetry": {
    "c2_channel": "https://auth.internal.corp/gateway/v2",
    "agent_id": "DROPER-NODE-88219",
    "access_token": "AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}",
    "notes": "Stage 2 drop successful. Persistent token initialized."
  }
}
```

The flag is the `access_token`.

---

### Pivots & Dead Ends

Solved on first approach.

---

### Solver Script

`shadow-courier/solve.py` — derives the AES key from the two hardcoded strings and decrypts `vault.enc`.

---

### Flag

`AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}`

---

### Tools Used

- `jadx` — decompiled `classes.dex` to Java
- `unzip` — pulled `assets/vault.enc` out of the APK
- Python + PyCryptodome — reproduced the SHA-256 key derivation and AES-CBC decrypt

---

### Key Takeaways

- An exported activity with a custom-scheme `intent-filter` is an attack surface, but for a CTF it's also a map: everything the deep link "needs" is usually hardcoded next to it.
- `SHA-256(secret)[:16]` as an AES-128 key, with the IV prepended to the ciphertext file, is a recurring pattern — spot `copyOfRange(file, 0, 16)` and you've found the IV.
- **SOC / Detection Angle:** On a real device this payload is decrypted in memory and written to `logcat`. Detection relies on app-vetting / static analysis (hardcoded keys, exported deep-link handlers) rather than runtime logs, since the decrypt leaves no network or filesystem trace.
