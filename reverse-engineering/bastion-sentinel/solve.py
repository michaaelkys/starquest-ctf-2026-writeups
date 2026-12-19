import lief,sys
b=lief.parse(sys.argv[1])
T=bytes(b.get_content_from_virtual_address(0x3260,256*16))
pat="AUTH-dddd-dddd-dddd"
cur={0:['']}
for ch in pat:
    nxt={}
    cs=[ord(c) for c in '0123456789'] if ch=='d' else [ord(ch)]
    for s,ps in cur.items():
        for c in cs:
            t=T[s*256+c]
            if t!=0xff: nxt.setdefault(t,[]).extend(p+chr(c) for p in ps)
    cur=nxt
print({k:len(v) for k,v in cur.items()})
open('/tmp/sol/cands.txt','w').write('\n'.join(cur.get(7,[])))
print(cur.get(7,[])[:10])
