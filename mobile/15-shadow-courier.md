[← All write-ups](../README.md)

# 15. Shadow Courier (Mobile Security)

Event: ASEAN StarQuest CTF 2026 | Category: Mobile Security | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## Inside the APK

`shadow_courier.zip` has one APK, `DeepLinkDropper.apk`, suspected of dropping a second stage when triggered by a crafted deep link. Unzipping it showed `classes.dex`, `resources.arsc`, and a 384-byte `assets/vault.enc`.

I decompiled `classes.dex` with `jadx` and checked `AndroidManifest.xml`. `MainActivity` only writes a log line, while `Stage2Activity` is exported and registered for a custom deep link:

```xml
<data android:scheme="cyberauth" android:host="stage2" android:path="/unlock"/>
```

## Reading the Deep-Link Handler

Opening `Stage2Activity.handleDeepLink()`, the app checks the URI and two query parameters against hardcoded values, then calls `unlockVault()`:

```java
private static final String EXPECTED_ACTION = "decrypt";
private static final String EXPECTED_TOKEN  = "CYBER-MASTER-2026";
private static final String HARDCODED_SALT  = "AJCCBC_SEC_VAULT_2026";
// requires cyberauth://stage2/unlock?auth_token=CYBER-MASTER-2026&action=decrypt
```

Looking inside `unlockVault()`, every piece needed to decrypt `vault.enc` is right there in the code:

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

Nothing depends on the device or runtime environment. The parameter `str` is just `auth_token`, which is hardcoded to `CYBER-MASTER-2026`, so I didn't need an emulator at all.

## Decrypting Offline

I pulled `assets/vault.enc` out of the APK:

```bash
unzip -o DeepLinkDropper.apk assets/vault.enc
```

Then I ran [`shadow-courier/solve.py`](shadow-courier/solve.py) (Python + PyCryptodome) to derive `key = SHA-256("CYBER-MASTER-2026:AJCCBC_SEC_VAULT_2026")[:16]` and decrypt the rest of `vault.enc` with AES-128-CBC using the first 16 bytes as the IV:

```bash
python3 solve.py vault.enc
```

Out came the decrypted JSON vault, with the flag sitting in `access_token`:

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

## Flag

`AJCCBC{d33p_l1nk_dr0pp3r-f7e289bcabf53dbe35d152ada6d386a6}`

## Takeaway

Before spinning up an emulator to trigger a deep link, check the handler in `jadx`. Half the time the expected query parameters, salt, and decryption routine are hardcoded right next to each other so you can decrypt the asset offline in seconds.
