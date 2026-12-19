M=0xffffffff
K=[0x1337c0de,0x5f3759df,0xdeadbeef,0xcafebabe,0x8badf00d,0xfeedface,0xd15ea5e,0xbaadf00d]
rol=lambda x,n:((x<<n)|(x>>(32-n)))&M
F=lambda r,k:((((r^k)*0x9e3779b9)&M)^rol(r,13))
L,R=0xbd387d27,0xd6b6d3c9
for k in reversed(K):
    L,R=R^F(L,k),L
tok=L.to_bytes(4,'little')+R.to_bytes(4,'little'); print(tok)
