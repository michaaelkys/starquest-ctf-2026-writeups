[← All write-ups](../README.md)

# 10. Spectre Core (Reverse Engineering)

Event: ASEAN StarQuest CTF 2026 | Category: Reverse Engineering | Difficulty: Medium | Points: 200 | Date solved: 2026-12-19

## First Look

Unzipping `spectre_core.zip` gave two files:

```text
spectre_core/firmware.spc    4528 bytes
spectre_core/spectre_runner  14584 bytes   (stripped 64-bit PIE ELF)
```

Running `strings -n 5 spectre_runner` gave away the architecture immediately:

```text
[-] Fatal: Unknown opcode 0x%02X at IP=%u
[-] Error: Invalid firmware magic
[-] Error: Firmware size mismatch: header specifies %u bytes, got %ld bytes
[+] SpectreVM Execution Engine v2.4 initialized
Usage: %s <firmware.spc>
```

Seeing "Unknown opcode" and "IP" means `spectre_runner` is a small custom virtual machine and `firmware.spc` is the bytecode it runs.

Peeking at the start of `firmware.spc` in hex:

```text
000000 53 50 43 01 01 00 34 02 00 00 00 00 ...   "SPC\x01", count=0x0234 (564), start IP=0
000010 f2 ff ff 00 5b 00 00 00 f2 ff ff 00 3f 00 ...  f2 ... '[' , f2 ... '?'
```

The math lines up cleanly: `16 + 564 * 8 = 4528` bytes, so it's a 16-byte header followed by 564 fixed 8-byte instructions.

## Reversing the VM

I opened `spectre_runner` in `objdump -d -M intel` and found the instruction loop at `0x1500`. Each 8-byte instruction splits into `op(1) a(1) b(1) c(1) imm32(4)`. The VM has 8 registers (`r0..r7`) and a single compare flag, and whenever `b > 7` it treats the second operand as `imm32` instead of a register.

Reading through the opcode switch gave me the full instruction table:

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

## Reading the Bytecode and Reversing the Cipher

I wrote a quick disassembler ([`spectre-core/disasm.py`](spectre-core/disasm.py)) and dumped `firmware.spc`. Stripping out a few always-true junk blocks (`movi r4, 0x77 / cmp r4, 0x77 / jeq`) padded between rounds, the whole program came down to this:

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

That 8-round mix is a standard Feistel network (`(L, R) -> (R, F(R, K) ^ L)`). The best part about a Feistel structure is that you can always undo a round without needing to invert `F`: given `(L', R')`, the previous step is just `R = L'` and `L = R' ^ F(L', K)`.

Running the 8 rounds backwards in Python from `0xbd387d27` and `0xd6b6d3c9` gave the activation token on the first try:

```bash
python3 solve.py
# b'SP3CTR3!'
```

Feeding `SP3CTR3!` into the binary inside a Linux sandbox unlocked the flag:

```bash
printf 'SP3CTR3!' | ./spectre_runner firmware.spc
# [?] Enter activation token:
# [+] Activation confirmed! Decrypting secure payload...
# [+] Flag: AJCCBC{...}
```

## The Script ([`spectre-core/solve.py`](spectre-core/solve.py))

```python
M=0xffffffff
K=[0x1337c0de,0x5f3759df,0xdeadbeef,0xcafebabe,0x8badf00d,0xfeedface,0x0d15ea5e,0xbaadf00d]
rol=lambda x,n:((x<<n)|(x>>(32-n)))&M
F=lambda r,k:((((r^k)*0x9e3779b9)&M)^rol(r,13))
L,R=0xbd387d27,0xd6b6d3c9          # target values from the final cmp
for k in reversed(K):              # undo each Feistel round
    L,R=R^F(L,k),L
print(L.to_bytes(4,'little')+R.to_bytes(4,'little'))
```

The disassembler is saved in [`spectre-core/disasm.py`](spectre-core/disasm.py).

## Flag

`AJCCBC{sp3ctr3_vm_d1s4ss3mbl3r-239e49647dcbff55196a86bd59272d1b}`

## Takeaway

Whenever a binary prints "Unknown opcode" and takes a separate data file, map out the dispatcher switch table and write a quick disassembler first. Once the custom bytecode turns back into readable instructions, reversing the cipher inside is usually straightforward.
