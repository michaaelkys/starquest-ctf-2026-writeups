[← All write-ups](../README.md)

# 04. Sticky Fingers (Forensics)

Event: ASEAN StarQuest CTF 2026 | Category: Forensics | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## What's in the Box

An employee quit abruptly and security suspects they walked out with company files. The triage archive has five Windows artifacts: four registry hives (`NTUSER.DAT`, `UsrClass.dat`, `SYSTEM`, `SOFTWARE`) and `setupapi.dev.log`. Putting those five together usually points straight to USB drive history.

## Digging Through the Hives

I tried installing `regipy` to parse the hives, which blew up during build because of a native dependency (`unicodecsv`). Rather than fight pip, I installed `python-registry` with `--no-deps` and threw together a small dump script to pull out the USB keys.

Walking through the files in order told the whole story:

1. `setupapi.dev.log` showed a hardware install for `USBSTOR\Disk&Ven_SanDisk&Prod_Ultra_Fit` (serial `4C530001280424103173`) on `2026-10-18` at `09:22`.
2. In `SYSTEM`, `ControlSet001\Enum\USBSTOR` confirmed the same drive with FriendlyName `"SanDisk Ultra Fit USB Device"`, and `MountedDevices` linked it to `\DosDevices\E:` and volume GUID `{b52f1e29-6134-11eb-a012-525400123456}`.
3. In `NTUSER.DAT`, `Explorer\MountPoints2` contained that exact volume GUID, tying the USB drive to this user account. `RecentDocs` also showed they opened `Q3_Executive_Compensation_Plan.docx`.

I checked for `ComDlg32` in `NTUSER.DAT` next to see open/save dialog history, which turned out to be missing. At that point I ran `strings` and `grep` across all the hives looking for `TOKEN` or `flag`, and got an instant hit inside `UsrClass.dat`.

## Finding the Flag in Shellbags

`UsrClass.dat` stores Windows shellbags, which keep track of folder view settings even after a USB drive is unplugged. Inside the shellbags were folders named `Confidential_Payroll`, `Executive_Comp`, and a suspicious one called `TOKEN-7573625f...`.

Everything after `TOKEN-` was plain hex, so a one-liner decoded it:

```text
$ python3 -c "print(bytes.fromhex('7573625f736e3166665f7368336c6c6234672d38...'))"
usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778
```

## Flag

`AJCCBC{usb_sn1ff_sh3llb4g-8e74997a1e763169d9d30fdf08f2f778}`

## Takeaway

Even when a USB stick is long gone, Windows leaves a breadcrumb trail across `setupapi.dev.log`, `USBSTOR`, `MountedDevices`, `MountPoints2`, and `UsrClass.dat` shellbags. And running `strings` across hives early can save a lot of time when a specific registry key isn't there.
