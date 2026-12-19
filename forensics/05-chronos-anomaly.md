[← All write-ups](../README.md)

# 05. Chronos Anomaly (Forensics)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Forensics | **Difficulty:** Medium | **Points:** 200 | **Date solved:** 2026-12-19

---

### Challenge Description
> Network monitoring flagged periodic off-hours outbound connections originating from an engineering workstation, and an endpoint forensic triage package was acquired for investigation. Examine the triage package to reconstruct host activity across the incident window and locate the unauthorized staging artifact.

Incident briefing IR-2026-1110-8841, host WIN-SEC-OPS-04 (jump host). EDR flagged odd execution and the network showed beaconing, but tier-1 found no rogue processes or persistence. Goal: rebuild the timeline and entry point, find the stealth persistence/staging mechanism, carve the hidden payload and get the flag. Flag format `AJCCBC{LeetCode-md5}`.

Files: `$MFT`, `$LogFile`, `Security.evtx`, `System.evtx`, `Microsoft-Windows-PowerShell4Operational.evtx`.

---

### Reconnaissance
The event logs are tiny (cleared), so the story is in what survived. The first Security record is the attacker clearing logs:

```text
cmd.exe /c "wevtutil cl Microsoft-Windows-PowerShell/Operational & wevtutil cl System & wevtutil cl Security"
```

Right after, PowerShell re-enabled process-creation auditing (`auditpol`, `ProcessCreationIncludeCmdLine_Enabled`) and ran recon: `whoami /user`, `hostname`, `ipconfig /all`, `route print`, `arp -a`, `netstat -ano`, `tasklist /svc`, `net user`, `net localgroup administrators`.

---

### Investigation
1. At 2026-11-17 23:33:12Z, `powershell.exe -ExecutionPolicy Bypass -NoProfile -EncodedCommand ...` was spawned by `WmiPrvSE.exe` as SYSTEM. A WMI parent means a WMI event subscription, which explains "no persistence found".
2. Decoded the base64 (UTF-16LE):

```powershell
$f = "C:\ProgramData\Diagnostics\diagtrack_cache.dat"
$r = gc $f -Stream "syspulse.dat"
$d = [Convert]::FromBase64String($r)
$k = [BitConverter]::GetBytes((gi $f).LastWriteTimeUtc.ToFileTimeUtc())
for($i=0; $i -lt $d.Length; $i++){ $d[$i] = $d[$i] -bxor $k[$i % 8] }
$c = [Text.Encoding]::UTF8.GetString($d)
```

   The payload hides in the alternate data stream `syspulse.dat`, base64-encoded and XORed with the file's last-write FILETIME as an 8-byte key.
3. Parsed `$MFT` (168,875 records). `diagtrack_cache.dat` is record 153662 with a resident `syspulse.dat` stream. A second record (154857, deleted, same name) has a different stream.
4. Timestomping: `$STANDARD_INFORMATION` created/modified = `132610401000000000` (Jan 2021). `$FILE_NAME` times = `134394319569036037` (2026-11-17, the real time). User-mode APIs only change `$SI`, so `$FN` keeps the truth.
5. XOR key from the `$SI` time gave garbage. Using each timestamp in both records as the key, only `134394319569036037` (the `$FN` time) produced readable text for the live record's stream:

```json
{"status":"active","channel":"c2.chronos-telemetry.internal","sync_interval":60,"payload":"AJCCBC{...}"}
```

---

### Pivots & Dead Ends
- **Tried:** XOR key = `$SI` modified time (`132610401000000000`) → **Result:** garbage → **Why:** that value was timestomped after/before the key was used → **Pivot to:** try every timestamp from the record's attributes.
- **Tried:** the second stream in deleted record 154857 → **Result:** no readable output with any key → **Why:** decoy from an earlier staging attempt → **Pivot to:** use the live record's stream only.
- **Tried:** `xxd`/`hexdump` module for evtx parsing → **Result:** missing → **Pivot to:** a stub `hexdump` module (only used for debug output).
- Not used: `$LogFile`. The `$MFT` alone was enough.

---

### Solver Script
```python
import base64, struct
b64 = b"fn+cnp8XqXR2f5zX..."  # syspulse.dat resident data from MFT record 153662 (BOM stripped)
key = struct.pack("<Q", 134394319569036037)  # $FILE_NAME time, not the stomped $SI time
d = base64.b64decode(b64)
print(bytes(x ^ key[i % 8] for i, x in enumerate(d)).decode())
```

---

### Flag
`AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}`

---

### Tools Used
- python-evtx: reading the Security and PowerShell logs
- Custom Python MFT parser: attributes, `$SI` vs `$FN` times, named `$DATA` streams
- Python: base64 and XOR

---

### Key Takeaways
- Compare `$SI` and `$FN` timestamps in the MFT. Differences expose timestomping, and `$FN` often holds the value a script used.
- Small resident alternate data streams live entirely inside the MFT record, so no disk image is needed.
- **SOC / Detection Angle:** Log clearing (Event 1102, `wevtutil cl`), `auditpol` changes (4719), PowerShell with `-EncodedCommand` whose parent is `WmiPrvSE.exe`, WMI permanent event subscriptions (Sysmon 19/20/21), and `Get-Content -Stream` on files in ProgramData.
