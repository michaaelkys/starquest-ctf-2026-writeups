[← All write-ups](../README.md)

# 10. Spectre Core (Reverse Engineering)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Reverse Engineering | **Difficulty:** Medium | **Points:** 200 | **Date solved:** 2026-12-19

---

### Challenge Description

> Build-pipeline monitoring flagged anomalous activity on a compilation server, resulting in the recovery of an unfamiliar binary and an associated data artifact for investigation. Analyze the executable and its companion data to determine how they operate together and recover the verification token.

I got `spectre_core.zip` with two files:

```text
spectre_core/firmware.spc    4528 bytes
spectre_core/spectre_runner  14584 bytes   (stripped 64-bit PIE ELF)
```

---

### Reconnaissance

```bash
strings -n 5 spectre_runner
```

```text
[-] Fatal: Unknown opcode 0x%02X at IP=%u
[-] Error: Invalid firmware magic
[-] Error: Firmware size mismatch: header specifies %u bytes, got %ld bytes
[+] SpectreVM Execution Engine v2.4 initialized
Usage: %s <firmware.spc>
```

"Unknown opcode" + "IP" means `spectre_runner` is a **custom virtual machine** and `firmware.spc` is its bytecode. The firmware header:

```text
000000 53 50 43 01 01 00 34 02 00 00 00 00 ...   "SPC\x01", count=0x0234 (564), start IP=0
000010 f2 ff ff 00 5b 00 00 00 f2 ff ff 00 3f 00 ...  f2 ... '[' , f2 ... '?'
```

Size check: `16 + 564*8 = 4528`, so the format is a 16-byte header followed by 564 fixed **8-byte instructions**.

---

### Solution

1. **Reverse the VM dispatcher** (function at `0x1500`). Instruction layout: `op(1) a(1) b(1) c(1) imm32(4)`, 8 registers `r0..r7`, one compare flag. If `b > 7`, the operand is `imm` instead of a register. Opcode table I recovered:

| Op | Meaning | Op | Meaning |
|---|---|---|---|
| 0x07 | halt | 0x81 | ror a, (c ? c : imm) |
| 0x13 | nop | 0x92 | sub a, b/imm |
| 0x2e | mul a, b/imm | 0xa4 | jmp imm |
| 0x37 | mov a, imm | 0xb9 | jump if flag set |
| 0x4b | xor a, b/imm | 0xcc | jump if flag clear |
| 0x5a | mov a, b | 0xd8 | cmp a, b/imm → flag |
| 0x6d | rol a, (c ? c : imm) | 0xe5 | getc → a |
| 0x7e | add a, b/imm | 0xf2 | putc a (or imm char) |

2. **Write a disassembler** (`disasm.py`) and read the program. In short:

```text
PUTS '[?] Enter activation token: '
 28-47  r0 = 4 bytes of input (LE), r1 = next 4 bytes      -> 8-byte token
 48-49  r6 = r0, r7 = r1                                   (saved for later)
 55-169 8 rounds, each with a different key K:
          r2 = ((r1 ^ K) * 0x9e3779b9) ^ rol(r1, 13) ^ r0
          r0 = r1 ; r1 = r2
        (round keys: 0x1337c0de, 0x5f3759df, 0xdeadbeef, 0xcafebabe,
                     0x8badf00d, 0xfeedface, 0x0d15ea5e, 0xbaadf00d)
 170-173 cmp r0, 0xbd387d27 ; cmp r1, 0xd6b6d3c9 -> else "Access Denied"
 240+   flag decrypted from r6 ^ r7 with the same round function as a keystream
```

The `movi r4, 0x77 / cmp r4, 0x77 / jeq` blocks between rounds are always-true junk to pad the code.

3. **Invert the Feistel network.** Each round is `(L, R) -> (R, F(R, K) ^ L)`, which is reversible without inverting `F`: given `(L', R')`, the previous state is `R = L'` and `L = R' ^ F(L', K)`. Running the 8 rounds backwards from the target constants:

```bash
python3 solve.py
# b'SP3CTR3!'
```

4. **Verify (sandboxed):**

```bash
printf 'SP3CTR3!' | ./spectre_runner firmware.spc
# [?] Enter activation token:
# [+] Activation confirmed! Decrypting secure payload...
# [+] Flag: AJCCBC{...}
```

---

### Pivots & Dead Ends

Solved on first approach.

---

### Solver Script

`spectre-core/solve.py`:

```python
M=0xffffffff
K=[0x1337c0de,0x5f3759df,0xdeadbeef,0xcafebabe,0x8badf00d,0xfeedface,0xd15ea5e,0xbaadf00d]
rol=lambda x,n:((x<<n)|(x>>(32-n)))&M
F=lambda r,k:((((r^k)*0x9e3779b9)&M)^rol(r,13))
L,R=0xbd387d27,0xd6b6d3c9          # target values from the final cmp
for k in reversed(K):              # undo each Feistel round
    L,R=R^F(L,k),L
print(L.to_bytes(4,'little')+R.to_bytes(4,'little'))
```

The disassembler is in `spectre-core/disasm.py`.

---

### Flag

`AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}`

---

### Tools Used

- `strings`, `od` — spotting the VM and the firmware header
- `objdump -d -M intel` — reversing the opcode dispatcher
- Python — custom disassembler and Feistel inverter
- Isolated Linux sandbox — confirming the token

---

### Key Takeaways

- "Unknown opcode" errors plus a separate data file mean a custom VM. Map the dispatcher's `cmp dl, OP` branches to an opcode table, write a 20-line disassembler, and the "firmware" turns into readable code.
- A Feistel structure (`L, R = R, F(R) ^ L`) is always invertible even when `F` is not. Run the rounds backwards from the expected output.
- **SOC / Detection Angle:** VM-based obfuscation hides logic from static AV signatures, so detection has to rely on behaviour (process lineage, file and network activity) and on hashing the loader *and* its separate bytecode file, since swapping the `.spc` changes behaviour without changing the loader's hash.
