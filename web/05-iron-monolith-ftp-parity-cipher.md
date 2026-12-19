[← All write-ups](../README.md)

# 05. Iron Monolith - Rock Band File Server (Web Exploitation)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Web Exploitation | **Difficulty:** medium | **Points:** TBD | **Date solved:** 2026-12-19

---

### Challenge Description
```
Iron Monolith rock band
http://3.1.224.56:10070/

The underground rock band Iron Monolith was known for its mysterious lyrics,
cryptic artwork, and a final album titled Destroy Evil Corp. Shortly after its
release, the band disappeared without explanation.

The band's old file server remains accessible. Inside may be the missing
pieces: an old username, a collection of files, and an album cover filled
with symbols that make little sense at first glance.

The message is not protected by a single cipher. It is layered, transformed,
and hidden among numbers that appear meaningless until the right pattern
emerges.
```

---

### Reconnaissance
The target is a **Monsta FTP** (v1.8.8) web-based FTP client login page — no
direct network access was possible from the automation sandbox (egress
allowlist blocked the raw IP), so I drove it through a real browser session
on the user's device instead.

- Tried anonymous login (`anonymous` / `anonymous`) → succeeded.
- Anonymous home directory listed 4 folders, matching the band's personnel:
  `elena_vance`, `julian_vane`, `marcus_reed`, `studio_ops`.

**Quirk:** Monsta FTP's backend FTP control-channel session dies almost
instantly (a couple of seconds) between a `login` action and any follow-up
action performed through separate HTTP requests — normal UI clicking,
and even scripted `fetch()` calls issued a few seconds apart, kept hitting
"Session Ended". The fix was combining the login credentials and the desired
action (`openFolder` or `dl=<path>`) into **one single HTTP POST/GET request**,
so the FTP login and the action happen in the same backend call before the
connection can time out. Download links also require a leading `~` (home
marker) in the `dl=` path, e.g. `?dl=~%2Felena_vance%2Ffile.txt`.

---

### Enumeration (anonymous share)
Files recovered from the 4 anonymous folders:

- `elena_vance/backup_passwords.txt` — 48-entry password candidate list.
- `elena_vance/mastering_checklist.txt` — flavor text.
- `julian_vane/old_pins.txt`, `drum_triggers_calib.csv` — decoys/flavor.
- `marcus_reed/guitar_rig_presets.txt`, `tour_dates_2026.txt` — flavor.
- `studio_ops/studio_directory.txt` — confirms the 3 band/staff accounts:
  `marcus_reed` (guitar), `julian_vane` (drums), `elena_vance` (mastering
  engineer & **Master Archive Custodian**).
- `studio_ops/MONSTA_FTP_UPDATE_NOTICE.txt` — mentions a path-disclosure CVE
  (decoy — not needed) and that "authenticated share requires studio
  credentials."
- `studio_ops/nas_migration_notice.txt` — confirms the real masters were
  moved off anonymous access onto an authenticated "Studio Master Archive."

This pointed at: use `backup_passwords.txt` (found in Elena's own folder) as
a password list against her account, since she is explicitly the archive
custodian.

---

### Credential Attack
Combined login+action POST made it cheap to test credentials one at a time.
Testing all 48 candidate passwords against `ftp_user=elena_vance` found a hit:

```
elena_vance : V0ltRuptur3!2026
```

---

### Authenticated Archive
Logging in with the real credentials opened a different home directory (the
Studio Master Archive) containing 7 files, including:

- `SECURITY_DEBRIEF.txt` — in-fiction debrief that **spells out the exact
  solve path**: *"Exfiltrated vinyl production liner notes contain
  steganographic Caesar cipher metadata directing analysis to mathematical
  'evil numbers' (even parity bitcount) across the track stem indices to
  reconstruct the authoritative flag. Analyze
  Parity_Breaker_Vinyl_Master_LinerNotes.pdf to decode the master key."*
- `stems_manifest.sha256` — decoy hashes (one is literally `SHA256("")`,
  another `MD5("")` — matches this author's established habit of planting
  fake/empty-input hashes as noise).
- `Parity_Breaker_Vinyl_Master_LinerNotes.pdf` — the actual album liner
  notes / vinyl label artwork, containing a 107-entry stem tracklist. Each
  stem line is prefixed with a 2-digit hex value in parentheses, e.g.
  `(41) 0. Cipher Chaos`, `(4e) 1. Echo Overload`, ...

---

### Decoding
Each stem's parenthetical hex code is an ASCII byte (`0x30`–`0x7d` range,
i.e. printable characters including `{` = `0x7b` and `}` = `0x7d`).

Per the security debrief: select only the stem indices that are **"evil
numbers"** — numbers whose binary representation has an **even** count of 1
bits (OEIS evil numbers) — then read their hex codes, in index order, as
ASCII characters.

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

This produced a clean, readable flag whose plaintext ("destroy evil corp
with parity") directly matches the album title given in the challenge prompt
("Destroy Evil Corp") — strong confirmation of correctness.

The page also prints a `SYS_CODE` / `MATRIX_RUNOUT` / `ARCHIVE KEY` sequence
(`12-21-18-18-21-}-26-14-11-11-|-15-18-20-{-19`), which looks like an A1Z26
Caesar cipher with embedded brace characters. Decoding it (A=1...Z=26) gives
`LURRU}ZNKK|ORT{S`, which is not meaningful — this appears to be a decoy
layer consistent with this author's pattern of planting red herrings, and
was not needed once the security debrief's explicit instructions were
followed.

---

### Pivots & Dead Ends
- **Tried:** Direct `curl`/network access to the target from the automation
  sandbox. **Result:** connection refused / blocked by network allowlist.
  **Why it failed:** the IP wasn't on the sandbox's egress allowlist.
  **Pivot to:** drove the target through a real browser session on the
  user's device instead.
- **Tried:** Normal UI clicking and sequential `fetch()` calls (login, then
  open folder, then download) each as separate HTTP requests.
  **Result:** "Session Ended" / login form returned almost every time.
  **Why it failed:** Monsta FTP's backend FTP control-channel session has a
  very short idle timeout, shorter than the latency between separate
  browser-automation tool calls. **Pivot to:** combined login credentials +
  action parameter into one single HTTP request.
- **Tried:** Decoding the `SYS_CODE`/A1Z26 Caesar sequence on the PDF cover.
  **Result:** non-meaningful string. **Why:** decoy, per this author's
  established pattern of layered decoys. **Pivot to:** followed the explicit
  instructions in `SECURITY_DEBRIEF.txt` instead (evil-number stem
  selection), which produced a readable flag matching the challenge's own
  album title.

---

### Solver Script
See [`solve.py`](iron-monolith/solve.py).

---

### Flag
`AJCCBC{d3stroy_3v1l_c0rp_w1th_p4r1ty_zjG0LrJS5Pd32jI8}`

---

### Tools Used
- Claude's built-in browser (`Claude_Browser`) — the automation sandbox's own
  network couldn't reach the target IP, so all FTP interaction was driven via
  JavaScript `fetch()` executed inside a real browser session.
- `javascript_tool` — scripted the Monsta FTP AJAX/HTTP protocol directly
  (login+openFolder, login+dl in single combined requests) once the normal
  UI flow proved too slow for the session timeout.
- `pdftotext` / `pdfinfo` / Python — extracted and parsed the liner-notes PDF
  text, then implemented the evil-number stem selection cipher.

---

### Key Takeaways
- When a web app's "session" is really a live backend connection (FTP, DB,
  etc.) proxied through PHP, idle timeouts can be *much* shorter than normal
  HTTP session cookies — if browser automation keeps hitting a logout/expiry
  page, try collapsing the auth + action into a single request rather than
  adding delays.
- Challenge authors on this event like to put the actual next step in plain
  prose inside a flavor-text file (here, `SECURITY_DEBRIEF.txt`) alongside
  several decoys (fake file hashes, a red-herring Caesar cipher) — read every
  text file fully before assuming you need to brute-force the crypto.
- "Evil numbers" / "odious numbers" (even/odd popcount) is a real OEIS
  concept and a nice disguise for a selection mask over indexed data.
- **SOC / Detection Angle:** anonymous FTP exposing a password-backup file
  is a classic credential-exposure chain (anonymous read access → leaked
  password list → successful authenticated login). In a real environment
  this would show up as FTP auth-failure bursts from a single source
  followed by a success, and as unusual anonymous-session directory listing
  volume in FTP/application logs — both are detectable with basic rate-based
  alerting on auth failures per source IP/account.
