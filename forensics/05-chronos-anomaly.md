[← All write-ups](../README.md)

# 05. Chronos Anomaly (Forensics)

Event: ASEAN StarQuest CTF 2026 | Category: Forensics | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## The Incident

We're looking at incident `IR-2026-1110-8841` on jump host `WIN-SEC-OPS-04`. EDR flagged weird execution and network monitors saw off-hours beaconing, yet tier-1 couldn't spot any rogue processes or obvious persistence. The triage package includes `$MFT`, `$LogFile`, `Security.evtx`, `System.evtx`, and `Microsoft-Windows-PowerShell4Operational.evtx`.

## Reading What Survived in the Logs

When I went to parse the `.evtx` files with `python-evtx`, it complained about a missing `hexdump` module (which it only uses for debug printing), so I dropped in a quick stub module to get it running.

The logs were tiny because the attacker wiped them right at the start. The very first Security record showed:

```text
cmd.exe /c "wevtutil cl Microsoft-Windows-PowerShell/Operational & wevtutil cl System & wevtutil cl Security"
```

Right after clearing the logs, PowerShell turned process-creation command-line auditing back on (`auditpol`, `ProcessCreationIncludeCmdLine_Enabled`) and ran basic host recon: `whoami /user`, `hostname`, `ipconfig /all`, `route print`, `arp -a`, `netstat -ano`, `tasklist /svc`, `net user`, and `net localgroup administrators`.

Then at `2026-11-17 23:33:12Z`, `WmiPrvSE.exe` spawned `powershell.exe -ExecutionPolicy Bypass -NoProfile -EncodedCommand ...` as `SYSTEM`. Seeing `WmiPrvSE.exe` as the parent points straight to a WMI event subscription, which explains why tier-1 missed the persistence.

Decoding that UTF-16LE base64 payload showed what the beacon was actually doing:

```powershell
$f = "C:\ProgramData\Diagnostics\diagtrack_cache.dat"
$r = gc $f -Stream "syspulse.dat"
$d = [Convert]::FromBase64String($r)
$k = [BitConverter]::GetBytes((gi $f).LastWriteTimeUtc.ToFileTimeUtc())
for($i=0; $i -lt $d.Length; $i++){ $d[$i] = $d[$i] -bxor $k[$i % 8] }
$c = [Text.Encoding]::UTF8.GetString($d)
```

So the real payload is sitting inside an NTFS alternate data stream named `syspulse.dat` on `C:\ProgramData\Diagnostics\diagtrack_cache.dat`, base64-encoded and XORed with the file's 8-byte `LastWriteTimeUtc` FILETIME.

## Carving the Stream Out of `$MFT`

I didn't even need `$LogFile` once I opened `$MFT`. Writing a small Python parser to scan all 168,875 MFT records turned up two entries for `diagtrack_cache.dat`:

- Record `153662` (live), with the `syspulse.dat` stream small enough to sit right inside the MFT record itself (resident data).
- Record `154857` (deleted), also carrying a `syspulse.dat` stream.

Checking the timestamps on the live record caught a clear case of timestomping. The `$STANDARD_INFORMATION` (`$SI`) created and modified times were `132610401000000000` (back in January 2021), while the `$FILE_NAME` (`$FN`) timestamp was `134394319569036037` (`2026-11-17`, matching the actual attack). Normal Windows user-mode APIs only change `$SI`, leaving `$FN` with the real time.

At first I tried decrypting with the `$SI` time (`132610401000000000`) and got complete garbage. I also tested the stream from deleted record `154857` against every timestamp and got nothing readable (looks like a leftover decoy from an earlier staging run). Looping over every timestamp on live record `153662` finally hit with the `$FN` value `134394319569036037`, spitting out clean JSON:

```json
{"status":"active","channel":"c2.chronos-telemetry.internal","sync_interval":60,"payload":"AJCCBC{...}"}
```

## The Script

```python
import base64, struct

b64 = b"fn+cnp8XqXR2f5zX..."  # syspulse.dat resident data from MFT record 153662 (BOM stripped)
key = struct.pack("<Q", 134394319569036037)  # $FILE_NAME time, not the stomped $SI time
d = base64.b64decode(b64)
print(bytes(x ^ key[i % 8] for i, x in enumerate(d)).decode())
```

## Flag

`AJCCBC{mft_t1m3st0mp_4ds_hunt-faed7d39aa0e6c7222ce39fa48ef7f2f}`

## Takeaway

Comparing `$SI` and `$FN` timestamps inside `$MFT` catches timestomping right away, and here `$FN` held the exact original timestamp the script needed as its XOR key. Also nice to remember: tiny alternate data streams live right inside the MFT record, so you don't need a full disk image to carve them out.
