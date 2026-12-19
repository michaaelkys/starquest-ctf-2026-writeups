[← All write-ups](../README.md)

# 11. Hyperion Aegis (Reverse Engineering)

**Event:** ASEAN StarQuest CTF 2026 | **Category:** Reverse Engineering | **Difficulty:** Hard | **Points:** 300 | **Date solved:** 2026-12-19

---

### Challenge Description

> During active containment of an enterprise server intrusion, incident responders isolated a suspicious staging binary from disk and routed it to analysis. Examine the recovered executable to determine what staging actions it performs and recover the containment token.

I got `hyperion_aegis.zip` with `hyperion_sentinel` (stripped 64-bit PIE ELF) and a `README.md`:

```text
Endpoint logs indicate the binary functions as a specialized staging agent designed to
execute stage-2 payloads only when supplied with a cryptographically valid operator token.

Static triage reveals minimal readable strings and an in-memory execution harness.
Reconstruct the validation logic, solve the underlying mathematical constraints,
and recover the activation token to decrypt the secured payload.
```

(The README mentions a `hashes.sha256` file, but it wasn't in the zip.)

---

### Reconnaissance

```bash
strings -n 5 hyperion_sentinel
```

```text
[-] Usage: %s <32-character-activation-key>
[-] Security Alert: Unsanctioned debugging or tracer detected. Execution terminated.
[-] Integrity Alert: JIT execution buffer checksum corrupted.
[-] mprotect RX transition failed
[-] Sentinel Access Denied: JIT constraint equations not satisfied.
```

Imports included `mmap`, `mprotect`, `ptrace`. "JIT", "mprotect RX" and "checksum" told me the check function is decrypted into memory at runtime, so it isn't visible in a normal disassembly.

From `main`:

1. Key must be 32 chars.
2. TracerPid + `ptrace` anti-debug.
3. `mmap` a page, then decrypt 0x690 bytes from `0x34a0`:

```asm
130c: mov eax,0x5a                  ; key byte seed
1320: movzx edx,BYTE PTR [rsi+rcx]  ; enc[i]
1324: xor edx,eax
1326: mov BYTE PTR [rbp+rcx],dl     ; out[i] = enc[i] ^ k
132a: lea edx,[rax+rax*8]
132d: lea eax,[rax+rdx*4+0xd]       ; k = 37*k + 13
1331: add eax,ecx                   ;   + i
```

4. FNV-1a checksum of the decrypted buffer must equal `0xd57ff0d0` (tamper check), then `mprotect(RX)` and `call rbp` with the key. If it returns 1, the key is SHA-256'd and used to decrypt the payload (ChaCha20 rounds visible right after).

---

### Solution

1. **Decrypt the JIT blob statically** with the same rolling XOR (`k = 37*k + 13 + i`, seed `0x5a`) and disassemble it with Capstone (`decrypt_jit.py`). I got 583 lines of clean x86: 8 blocks, each ending in `cmp r10d, CONST / jne fail`.

2. **Read the constraints.** Each block loads pairs of 4-byte key chunks `x0..x7` and uses Mixed Boolean-Arithmetic (MBA) obfuscation:

```asm
mov ecx, eax ; or ecx, edx      ; (a|b)
mov esi, eax ; and esi, edx     ; (a&b)
add ecx, esi                    ; (a|b)+(a&b) == a+b
...
xor ecx, edx ; and esi,edx ; shl esi,1 ; add ecx,esi   ; (a^b)+2(a&b) == a+b
```

So under the noise each block is a linear equation mod 2^32 over the 8 dwords: 8 equations, 8 unknowns.

3. **Solve with z3.** Rather than simplify by hand, I wrote a tiny symbolic emulator for the handful of instructions used (`mov/or/and/xor/add/shl/imul/cmp`). It turns each `cmp` into a z3 constraint, and I added "every byte is printable":

```bash
python3 solve.py
# sat
# b'HYP3R10N_AEGIS_J1T_MBA_SOLVER_99'
# unique? unsat
```

The second check (excluding that solution) is `unsat`, so the key is unique.

4. **Verify (sandboxed):**

```bash
./hyperion_sentinel HYP3R10N_AEGIS_J1T_MBA_SOLVER_99
# [+] JIT constraint evaluation verified: 8/8 MBA equations satisfied.
# [+] Aegis Sentinel Authentication Accepted.
# [+] Master Payload Decrypted: AJCCBC{...}
```

---

### Pivots & Dead Ends

Solved on first approach. (Debugging the JIT live was never an option because of the ptrace/TracerPid checks, so static decryption was the plan from the start.)

---

### Solver Script

`hyperion-aegis/decrypt_jit.py` (decrypt + disassemble):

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

`hyperion-aegis/solve.py` (symbolic emulation → z3):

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

---

### Flag

`AJCCBC{hyp3r10n_j1t_c0nstr41nts-cb7ea159e72dfa9a535bd140f02bffe6}`

---

### Tools Used

- `strings`, `objdump` — triage and main-function disassembly
- Python + LIEF + Capstone — decrypting and disassembling the JIT code
- z3 — solving the 8 MBA equations
- Isolated Linux sandbox — confirming the key

---

### Key Takeaways

- `mmap` + `mprotect(PROT_READ|PROT_EXEC)` + `call reg` means runtime-decrypted code. Find the decrypt loop, copy it into Python, and disassemble the output.
- MBA patterns like `(a|b)+(a&b)` and `(a^b)+2*(a&b)` are just `a+b`. Instead of simplifying by hand, emulate the instructions symbolically and let z3 do the algebra.
- **SOC / Detection Angle:** Anonymous RW→RX `mprotect` transitions and execution from non-file-backed memory are classic in-memory loader signs. EDR telemetry on `mprotect` with `PROT_EXEC` on anonymous mappings, or YARA scans of process memory, would flag this agent.
