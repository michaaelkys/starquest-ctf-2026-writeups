[← All write-ups](../README.md)

# 09. Bastion Sentinel (Reverse Engineering)

Event: ASEAN StarQuest CTF 2026 | Category: Reverse Engineering | Difficulty: Easy | Points: 100 | Date solved: 2026-12-19

## What's Inside the Zip

Unzipping `bastion_sentinel.zip` gave me two files: `bastion_agent` (a stripped 64-bit PIE ELF binary) and `incident_triage.txt`. The triage note laid out the exact activation key format right away:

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

## Checking Out the Binary

I started with `file` and `strings`:

```bash
file bastion_agent
# ELF 64-bit LSB pie executable, x86-64, dynamically linked, stripped
strings -n 4 bastion_agent
```

No hardcoded key or flag popped out, only imports like `ptrace`, `fopen`, `fgets`, `strtol`, plus `/proc/self/status` and `TracerPid:`. That's two classic anti-debug checks (self-`ptrace` and reading `TracerPid`), so I skipped GDB and stuck to reading the disassembly in `objdump -d -M intel`.

Walking through `main`:

1. It checks `strlen(argv[1]) == 0x13` (19 characters) and bails otherwise.
2. It runs the `TracerPid` and `ptrace(PTRACE_TRACEME)` checks. The ptrace return value (`sar rax,63`) becomes the starting state (`0` when no debugger is attached).
3. Then it enters this small loop over every character of the key:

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

Right after the loop, it builds an AES S-box and hashes the key with SHA-256 to decrypt the payload, so we need the exact key.

That loop is a simple state machine (a DFA) backed by a 256-column lookup table at `0x3260`. It starts at state `0`, uses every input character to jump to the next state (`T[state * 256 + c]`), rejects if it ever hits `0xff`, and only accepts if it finishes in state `7`.

## Walking the State Machine

I dumped 16 rows (`16 * 256` bytes) starting at virtual address `0x3260` using Python and LIEF.

On my first try, I searched over all printable ASCII characters for 19 steps and got thousands of random valid strings (`A-2------------8819`, and so on). The state table alone is pretty loose. Once I narrowed the allowed characters to match the triage note's `AUTH-dddd-dddd-dddd` pattern, everything collapsed to one single answer:

```bash
python3 solve.py bastion_agent
# {4: 110, 2: 120, 1: 40, 6: 81, 3: 43, 5: 12, 0: 12, 7: 1}
# ['AUTH-7731-9842-8819']
```

Only `AUTH-7731-9842-8819` landed in state `7`, and the trailing `8819` even matched `IR-2026-8819` from the triage note.

I ran the binary with that key in an isolated Linux sandbox to get the flag:

```bash
./bastion_agent AUTH-7731-9842-8819
# [+] Sentinel authorization accepted.
# [+] Operational Payload: AJCCBC{...}
```

## The Script ([`bastion-sentinel/solve.py`](bastion-sentinel/solve.py))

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

## Flag

`AJCCBC{b4st10n_st4t3_m4ch1n3-4d0fbd3cb08e31d445f5f3a8fa8ba8fb}`

## Takeaway

When a key check loops through `state = T[state * 256 + c]` with an `0xff` reject value and checks a final state at the end, you can dump the table and search valid paths instead of brute-forcing 10^12 combinations. And always apply the format hints from the handout before assuming the table is ambiguous.
