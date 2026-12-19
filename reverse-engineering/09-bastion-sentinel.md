[← All write-ups](../README.md)

# 09. Bastion Sentinel (Reverse Engineering)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Reverse Engineering | **Difficulty:** Easy | **Points:** 100 | **Date solved:** 2026-12-19

---

### Challenge Description

> Host intrusion detection on a perimeter jump host alerted on an uncataloged binary executing in a privileged context, and the recovered executable along with initial triage notes have been provided. Analyze the executable and triage notes to determine its runtime behavior and recover the containment token.

I got `bastion_sentinel.zip` with two files: `bastion_agent` (stripped 64-bit PIE ELF) and `incident_triage.txt`. The triage note said:

```text
INCIDENT ID: IR-2026-8819-LIN
...
2. The daemon terminates immediately unless supplied with an operational activation key
   matching the threat actor's staging convention.
3. Volatile memory forensics recovered remnants of the operational deployment guide:
   - Key Format: AUTH-XXXX-XXXX-XXXX (19 characters)
   - Structure: Static prefix "AUTH-" followed by three 4-digit security segments separated by hyphens.
   - Character set: Segment characters strictly consist of decimal digits [0-9].

TASK:
Reverse engineer the activation binary (bastion_agent), determine the authorized
activation key, and extract the operational payload.
```

---

### Reconnaissance

```bash
file bastion_agent
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
strings -n 4 bastion_agent
```

`strings` showed no key and no flag, only imports: `ptrace`, `fopen`, `fgets`, `strtol`, and `/proc/self/status` / `TracerPid:`. That's two anti-debug checks (self-`ptrace` plus reading `TracerPid`), so I stayed static instead of stepping through it in GDB.

Disassembling `main` (`objdump -d -M intel`):

1. `strlen(argv[1]) == 0x13` (19 chars), otherwise exit.
2. TracerPid / `ptrace(PTRACE_TRACEME)` checks. The ptrace result (`sar rax,63`) becomes the **start state**: 0 when no debugger is attached.
3. The key check loop:

```asm
11f9: movzx eax,al              ; state
11fc: movzx ecx,BYTE PTR [rdx]  ; key char
11ff: shl   rax,0x8
1203: add   rax,rsi             ; rsi = table @ 0x3260
1206: movzx eax,BYTE PTR [rax+rcx*1]   ; state = T[state*256 + c]
120a: cmp   al,0xff             ; 0xff = reject
...
1223: cmp   al,0x7              ; accept only if final state == 7
```

That's a **DFA (state machine)**: a 256-column transition table at `0x3260`, start state 0, dead state `0xff`, accepting state 7. After that, the code builds an AES S-box and SHA-256s the key to decrypt the payload, so the key has to be exact.

---

### Solution

1. **Dump the table.** I read 16 × 256 bytes from virtual address `0x3260` with LIEF.
2. **Walk the DFA over the known format.** Without a format the DFA accepts many strings (I tried full printable ASCII first and got thousands of paths). Restricting to `AUTH-dddd-dddd-dddd` and keeping only branches that never hit `0xff`:

```bash
python3 solve.py bastion_agent
# {4: 110, 2: 120, 1: 40, 6: 81, 3: 43, 5: 12, 0: 12, 7: 1}
# ['AUTH-7731-9842-8819']
```

Exactly **one** string ends in accepting state 7: `AUTH-7731-9842-8819`. The last segment, `8819`, matches the incident ID `IR-2026-8819`.

3. **Verify (sandboxed, not on my host).**

```bash
./bastion_agent AUTH-7731-9842-8819
# [+] Sentinel authorization accepted.
# [+] Operational Payload: AJCCBC{...}
```

---

### Pivots & Dead Ends

- **Tried:** BFS over all printable ASCII for 19 chars → **Result:** thousands of accepted paths (`A-2------------8819`, …) → **Why it failed:** the DFA alone is loose; the format constraint is what makes it unique → **Pivot to:** restricting the alphabet to the triage note's `AUTH-` + digits format.

---

### Solver Script

`bastion-sentinel/solve.py`:

```python
import lief,sys
b=lief.parse(sys.argv[1])
T=bytes(b.get_content_from_virtual_address(0x3260,256*16))   # DFA table
pat="AUTH-dddd-dddd-dddd"
cur={0:['']}                                                # start state 0
for ch in pat:
    nxt={}
    cs=[ord(c) for c in '0123456789'] if ch=='d' else [ord(ch)]
    for s,ps in cur.items():
        for c in cs:
            t=T[s*256+c]
            if t!=0xff: nxt.setdefault(t,[]).extend(p+chr(c) for p in ps)
    cur=nxt
print({k:len(v) for k,v in cur.items()})
print(cur.get(7,[]))                                        # accepting state 7
```

---

### Flag

`AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}`

---

### Tools Used

- `file`, `strings` — triage, found the anti-debug imports
- `objdump -d -M intel` — disassembly of main and the DFA loop
- Python + LIEF — dumping the transition table and walking the DFA
- Isolated Linux sandbox — running the binary with the recovered key

---

### Key Takeaways

- A loop of `state = T[state*256 + c]` with a `0xff` reject and a final `cmp al, N` is a table-driven DFA. Dump the table and search it; don't brute force 10^12 keys.
- Use every hint in the handout: the format note shrank the search from thousands of accepted strings to one, and the incident ID showed up in the key.
- **SOC / Detection Angle:** Look for unknown dot-files in `/usr/local/bin` (`.sysstatd`), processes calling `ptrace(PTRACE_TRACEME)` on themselves, and reads of `/proc/self/status`. auditd rules on `ptrace` syscalls and file integrity monitoring on bin directories would catch this staging.
