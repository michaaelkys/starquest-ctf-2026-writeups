[← All write-ups](../README.md)

# 11. Hyperion Aegis (Reverse Engineering)

Event: ASEAN StarQuest CTF 2026 | Category: Reverse Engineering | Difficulty: Hard | Points: 300 | Date solved: 2026-12-19

## Opening the Archive

`hyperion_aegis.zip` came with `hyperion_sentinel` (a stripped 64-bit PIE ELF) and a short `README.md`:

```text
Endpoint logs indicate the binary functions as a specialized staging agent designed to
execute stage-2 payloads only when supplied with a cryptographically valid operator token.

Static triage reveals minimal readable strings and an in-memory execution harness.
Reconstruct the validation logic, solve the underlying mathematical constraints,
and recover the activation token to decrypt the secured payload.
```

Running `strings -n 5 hyperion_sentinel` gave a pretty clear picture of what was going on:

```text
[-] Usage: %s <32-character-activation-key>
[-] Security Alert: Unsanctioned debugging or tracer detected. Execution terminated.
[-] Integrity Alert: JIT execution buffer checksum corrupted.
[-] mprotect RX transition failed
[-] Sentinel Access Denied: JIT constraint equations not satisfied.
```

The imports included `mmap`, `mprotect`, and `ptrace`. Between "JIT", "mprotect RX", and the checksum error, the real key check was clearly encrypted in the binary and unpacked into executable memory at runtime.

## Finding the Decrypt Loop

Disassembling `main` with `objdump` showed four steps:

1. Check that the input key is 32 characters long.
2. Run `TracerPid` and `ptrace` anti-debug checks (making live debugging more trouble than it's worth).
3. `mmap` a page and decrypt `0x690` bytes from virtual address `0x34a0` using a rolling XOR:

```asm
130c: mov eax,0x5a                  ; key byte seed
1320: movzx edx,BYTE PTR [rsi+rcx]  ; enc[i]
1324: xor edx,eax
1326: mov BYTE PTR [rbp+rcx],dl     ; out[i] = enc[i] ^ k
132a: lea edx,[rax+rax*8]
132d: lea eax,[rax+rdx*4+0xd]       ; k = 37*k + 13
1331: add eax,ecx                   ;   + i
```

4. Check that the FNV-1a checksum of the decrypted buffer equals `0xd57ff0d0`, flip the memory page to `RX` with `mprotect`, and `call rbp` with our key. If that returns `1`, it SHA-256 hashes the key and decrypts the final payload with ChaCha20.

## Unpacking and Solving the JIT Code

I copied that rolling XOR loop (`k = 37*k + 13 + i`, starting from `0x5a`) into Python with LIEF and disassembled the decrypted `0x690` bytes using Capstone ([`hyperion-aegis/decrypt_jit.py`](hyperion-aegis/decrypt_jit.py)).

That gave 583 lines of clean x86 split into 8 blocks, each ending in `cmp r10d, CONST / jne fail`. Each block loads pairs of 4-byte chunks (`x0..x7`) from the 32-byte key and runs Mixed Boolean-Arithmetic (MBA) obfuscation on them, like:

```asm
mov ecx, eax ; or ecx, edx      ; (a|b)
mov esi, eax ; and esi, edx     ; (a&b)
add ecx, esi                    ; (a|b)+(a&b) == a+b
...
xor ecx, edx ; and esi,edx ; shl esi,1 ; add ecx,esi   ; (a^b)+2(a&b) == a+b
```

Underneath the bitwise gymnastics, `(a|b) + (a&b)` and `(a^b) + 2*(a&b)` are both just `a + b`, meaning the 8 blocks are really 8 equations over our 8 32-bit chunks.

Instead of simplifying 583 lines of assembly by hand, I wrote a tiny symbolic emulator ([`hyperion-aegis/solve.py`](hyperion-aegis/solve.py)) for the handful of instructions used (`mov`, `or`, `and`, `xor`, `add`, `shl`, `imul`, `cmp`). Every `cmp` becomes a z3 constraint, plus a printable-ASCII constraint on every byte.

Running z3 solved it right away:

```bash
python3 solve.py
# sat
# b'HYP3R10N_AEGIS_J1T_MBA_SOLVER_99'
# unique? unsat
```

Checking for any second solution returned `unsat`, so the key is unique. Passing it to the binary inside a Linux sandbox decrypted the flag:

```bash
./hyperion_sentinel HYP3R10N_AEGIS_J1T_MBA_SOLVER_99
# [+] JIT constraint evaluation verified: 8/8 MBA equations satisfied.
# [+] Aegis Sentinel Authentication Accepted.
# [+] Master Payload Decrypted: AJCCBC{...}
```

## The Scripts

[`hyperion-aegis/decrypt_jit.py`](hyperion-aegis/decrypt_jit.py) (decrypt and disassemble the JIT buffer):

```python
import lief,sys,capstone
b=lief.parse(sys.argv[1])
enc=bytes(b.get_content_from_virtual_address(0x34a0,0x690))
out=bytearray();a=0x5a
for i,c in enumerate(enc):
    out.append(c^(a&0xff)); a=(37*a+13+i)&0xffffffff
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for ins in md.disasm(bytes(out),0): print(f"{ins.address:4x} {ins.mnemonic} {ins.op_str}")
```

[`hyperion-aegis/solve.py`](hyperion-aegis/solve.py) (symbolic emulation into z3):

```python
import re,z3
lines=open('jit.asm').read().splitlines()
X=[z3.BitVec(f'x{i}',32) for i in range(8)]   # key as 8 little-endian dwords
R={}; s=z3.Solver()
def val(o):
    m=re.match(r'dword ptr \[rdi(?: \+ (0x[0-9a-f]+|\d+))?\]',o)
    if m: return X[int(m.group(1) or '0',0)//4]
    if re.match(r'^(0x[0-9a-f]+|\d+)$',o): return z3.BitVecVal(int(o,0),32)
    return R[o]
for l in lines:
    p=l.split(None,2)
    if len(p)<2: continue
    m=p[1]; ops=[x.strip() for x in p[2].split(',')] if len(p)>2 else []
    if m=='mov' and ops[0]!='rbp': R[ops[0]]=val(ops[1])
    elif m=='xor': R[ops[0]]=z3.BitVecVal(0,32) if ops[0]==ops[1] else R[ops[0]]^val(ops[1])
    elif m=='or':  R[ops[0]]=R[ops[0]]|val(ops[1])
    elif m=='and': R[ops[0]]=R[ops[0]]&val(ops[1])
    elif m=='add': R[ops[0]]=R[ops[0]]+val(ops[1])
    elif m=='shl': R[ops[0]]=R[ops[0]]<<val(ops[1])
    elif m=='imul':R[ops[0]]=val(ops[1])*val(ops[2])
    elif m=='cmp': s.add(R[ops[0]]==val(ops[1]))   # each check becomes a constraint
for x in X:
    for k in range(4):
        b=z3.Extract(8*k+7,8*k,x); s.add(b>=0x21,b<=0x7e)
print(s.check()); mdl=s.model()
print(b''.join(mdl[x].as_long().to_bytes(4,'little') for x in X))
```

## Flag

`AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}`

## Takeaway

Seeing `mmap` + `mprotect(RX)` + `call reg` means the real checker is unpacked at runtime; copying the decrypt loop into Python beats fighting anti-debug checks in a debugger. And when the unpacked code is full of MBA bit-tricks, feeding the assembly straight into a tiny z3 emulator saves you from doing algebra by hand.
