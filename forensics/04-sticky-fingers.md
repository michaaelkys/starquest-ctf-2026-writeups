[← All write-ups](../README.md)

# 04. Sticky Fingers (Forensics)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Forensics | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

> **Flag status: UNCONFIRMED.** The artifacts contained only the inner text. I added the `AJCCBC{}` wrapper myself by copying the format of the other challenges. If the platform rejects it, submit the bare string.

---

### Challenge Description
> Corporate security operations initiated an insider threat investigation following the abrupt departure of an employee with access to proprietary repositories, and a forensic triage package from the user's primary workstation was secured for review. Examine the workstation triage archive to determine what actions occurred prior to the employee's departure and recover the exfiltrated artifact.

Files given: `NTUSER.DAT`, `UsrClass.dat`, `SYSTEM`, `SOFTWARE` (registry hives) and `setupapi.dev.log`. The theme is removable-media activity on a Windows host.

---

### Reconnaissance
Five artifacts that all point at USB history. I grepped every hive for flag-like strings first, then parsed the relevant keys.

---

### Investigation
1. `setupapi.dev.log`: a hardware-initiated install of `USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit`, serial `4C530001280424103173`, at 2026-10-18 09:22.
2. `SYSTEM`: `ControlSet001\Enum\USBSTOR` confirms the same device (FriendlyName "SanDisk Ultra Fit USB Device"). `MountedDevices` maps `\DosDevices\E:` and volume `{b52f1e29-6134-11eb-a012-525400123456}` to it.
3. `NTUSER.DAT`: `Explorer\MountPoints2` contains that same volume GUID, which proves this user account accessed the drive. `RecentDocs` lists `Q3_Executive_Compensation_Plan.docx`.
4. `UsrClass.dat` (shellbags): folder names `Confidential_Payroll` and `Executive_Comp`, then a folder named `TOKEN-7573625f...`.
5. The folder name after `TOKEN-` is hex. Decoding it:

```text
$ python3 -c "print(bytes.fromhex('7573625f736e3166665f7368336c6c6234672d38...'))"
usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778
```

---

### Pivots & Dead Ends
- **Tried:** `python-registry`/`regipy` install → **Result:** `regipy` failed to build → **Why:** native dependency `unicodecsv` → **Pivot to:** `python-registry` with `--no-deps` plus a small dump script.
- **Tried:** parsing `ComDlg32` in NTUSER → **Result:** key not found → **Pivot to:** `strings` across all hives for `TOKEN`/`flag`, which found the shellbag folder name.

---

### Solver Script
Not needed beyond one decode line (above).

---

### Flag
`AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}` (wrapper added by me, see note at top)

---

### Tools Used
- python-registry: dumping USBSTOR, MountedDevices, MountPoints2, RecentDocs
- strings/grep: locating the TOKEN folder name inside UsrClass.dat
- Python: hex decode

---

### Key Takeaways
- Shellbags keep the names of folders a user browsed, even on removable media that is long gone. The flag was literally a folder name.
- Chain: `setupapi.dev.log` (first install time) → `USBSTOR` (device) → `MountedDevices` (drive letter/GUID) → `MountPoints2` (which user) → shellbags/RecentDocs (what they opened).
- **SOC / Detection Angle:** Alert on USBSTOR first-seen events on sensitive hosts (Event ID 6416 with auditing, or Sysmon registry events), and on access to payroll or compensation paths followed by removable-media mounts.
