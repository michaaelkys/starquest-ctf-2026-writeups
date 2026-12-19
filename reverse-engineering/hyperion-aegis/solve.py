import re,z3
lines=open('jit.asm').read().splitlines()
X=[z3.BitVec(f'x{i}',32) for i in range(8)]
R={}
s=z3.Solver()
def val(o):
    o=o.strip()
    m=re.match(r'dword ptr \[rdi(?: \+ (0x[0-9a-f]+|\d+))?\]',o)
    if m: return X[int(m.group(1) or '0',0)//4]
    if re.match(r'^(0x[0-9a-f]+|\d+)$',o): return z3.BitVecVal(int(o,0),32)
    return R[o]
for l in lines:
    p=l.split(None,2); 
    if len(p)<2: continue
    m=p[1]; ops=[x.strip() for x in p[2].split(',')] if len(p)>2 else []
    if m=='mov' and ops[0]!='rbp': R[ops[0]]=val(ops[1])
    elif m=='xor': R[ops[0]]=z3.BitVecVal(0,32) if ops[0]==ops[1] else R[ops[0]]^val(ops[1])
    elif m=='or': R[ops[0]]=R[ops[0]]|val(ops[1])
    elif m=='and': R[ops[0]]=R[ops[0]]&val(ops[1])
    elif m=='add': R[ops[0]]=R[ops[0]]+val(ops[1])
    elif m=='shl': R[ops[0]]=R[ops[0]]<<val(ops[1])
    elif m=='imul': R[ops[0]]=val(ops[1])*val(ops[2])
    elif m=='cmp': s.add(R[ops[0]]==val(ops[1]))
for x in X:
    for k in range(4):
        b=z3.Extract(8*k+7,8*k,x); s.add(b>=0x21,b<=0x7e)
print(s.check())
mdl=s.model()
key=b''.join(mdl[x].as_long().to_bytes(4,'little') for x in X)
print(key)
s.add(z3.Or([x!=mdl[x] for x in X])); print('unique?',s.check())
