[← All write-ups](../README.md)

# 18. Iron Monolith - Rock Band File Server (Web Exploitation)

Event: ASEAN StarQuest CTF 2026 | Category: Web Exploitation | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## Starting Out

The prompt gives us a link (`http://3.1.224.56:10070/`) for the old file server of a fictional underground rock band called Iron Monolith, whose last album was titled *Destroy Evil Corp*.

Visiting the site brought up a Monsta FTP v1.8.8 web login page. First thing I tried was `anonymous` / `anonymous`, and it let me right in. Inside were four folders named after the band and studio crew: `elena_vance`, `julian_vane`, `marcus_reed`, and `studio_ops`.

## Fighting the Session Timeout

Right away I hit an annoying quirk. Clicking around the UI normally, or even running separate `fetch()` calls in DevTools a few seconds apart (login, then open folder, then download), kept booting me back to a "Session Ended" screen. Monsta FTP's backend FTP control connection was dropping almost immediately between HTTP requests.

To get around that, I combined the login credentials and the action (`openFolder` or `dl=<path>`) into a single HTTP request so the server logs in and executes the command in one shot before anything can time out. Download paths also needed a leading `~` (for example `?dl=~%2Felena_vance%2Ffile.txt`).

## Digging Through the Anonymous Share

Once downloads were working reliably, I pulled everything from the four folders:

- `elena_vance/backup_passwords.txt` (a list of 48 candidate passwords) and `mastering_checklist.txt` (flavor text).
- `julian_vane/old_pins.txt` and `drum_triggers_calib.csv` (decoys and flavor text).
- `marcus_reed/guitar_rig_presets.txt` and `tour_dates_2026.txt` (flavor text).
- `studio_ops/studio_directory.txt`, which lists `marcus_reed` (guitar), `julian_vane` (drums), and `elena_vance` (mastering engineer and Master Archive Custodian).
- `studio_ops/MONSTA_FTP_UPDATE_NOTICE.txt`, which mentions a path-disclosure CVE (turned out to be a decoy) and notes that the authenticated share requires studio credentials.
- `studio_ops/nas_migration_notice.txt`, confirming the real master files were moved off anonymous access into an authenticated Studio Master Archive.

Elena is the archive custodian and left 48 backup passwords sitting in her own public folder. Using the single-request login trick, I tested all 48 passwords against `ftp_user=elena_vance` and got a hit:

```text
elena_vance : V0ltRuptur3!2026
```

## Inside the Master Archive

Logging in with Elena's credentials opened a new directory with 7 files. Three of them stood out:

- `SECURITY_DEBRIEF.txt`, which basically spelled out the rest of the challenge: "Exfiltrated vinyl production liner notes contain steganographic Caesar cipher metadata directing analysis to mathematical 'evil numbers' (even parity bitcount) across the track stem indices to reconstruct the authoritative flag. Analyze Parity_Breaker_Vinyl_Master_LinerNotes.pdf to decode the master key."
- `stems_manifest.sha256`, which only held empty-string hashes (`SHA256("")` and `MD5("")`) as a decoy.
- `Parity_Breaker_Vinyl_Master_LinerNotes.pdf`, the album liner notes containing a 107-entry tracklist where every stem starts with a 2-digit hex value in parentheses, like `(41) 0. Cipher Chaos` and `(4e) 1. Echo Overload`.

## Decoding the Liner Notes

Before following the debrief, I got briefly sidetracked by a `SYS_CODE` / `MATRIX_RUNOUT` / `ARCHIVE KEY` line printed on the PDF cover: `12-21-18-18-21-}-26-14-11-11-|-15-18-20-{-19`. It looked like an A1Z26 cipher with braces mixed in, so I decoded it (`A=1` through `Z=26`) and got `LURRU}ZNKK|ORT{S`. That looked like junk, so I dropped it and went back to `SECURITY_DEBRIEF.txt`.

Each stem's hex value in parentheses was in the printable ASCII range (`0x30` to `0x7d`, which includes `{` and `}`). Following the debrief, I extracted the text with `pdftotext`, grabbed all `(hex) index.` pairs, filtered for indices that are "evil numbers" (numbers whose binary form has an even count of `1` bits), and converted those hex bytes to characters in order.

```python
import re

text = open('liner.txt', encoding='utf-8').read()
pattern = re.compile(r'\((\w{2})\)\s+(\d{1,3})\.\s')
stems = {int(idx): hexval for hexval, idx in pattern.findall(text)}

def popcount_even(n):
    return bin(n).count('1') % 2 == 0

evil = [i for i in sorted(stems) if popcount_even(i)]
flag = ''.join(chr(int(stems[i], 16)) for i in evil)
print(flag)
```

That printed a clean flag reading "destroy evil corp with parity", matching the album title from the prompt.

The full script is in [`solve.py`](iron-monolith/solve.py).

## Flag

`AJCCBC{d3stroy_3v1l_c0rp_w1th_p4r1ty_zjG0LrJS5Pd32jI8}`

## Takeaway

If a web client proxies a real backend connection like FTP and keeps timing out between clicks, cramming login plus the action into one request can keep it alive long enough to work. Also, always read every boring text file in the archive before chasing weird ciphers on the cover, because `SECURITY_DEBRIEF.txt` literally told me what to do.
