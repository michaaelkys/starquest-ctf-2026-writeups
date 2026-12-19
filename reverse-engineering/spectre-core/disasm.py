import struct,sys
d=open(sys.argv[1],'rb').read()
n=struct.unpack_from('<H',d,6)[0]; start=struct.unpack_from('<I',d,8)[0]
print('n',n,'start',start)
names={0x07:'halt',0x13:'nop',0x2e:'mul',0x37:'movi',0x4b:'xor',0x5a:'mov',0x6d:'rol',0x7e:'add',0x81:'ror',0x92:'sub',0xa4:'jmp',0xb9:'jeq',0xcc:'jne',0xd8:'cmp',0xe5:'getc',0xf2:'putc'}
out=''
for i in range(n):
    op,a,b,c,imm=struct.unpack_from('<BBBBI',d,16+8*i)
    if op==0xf2 and a>7: out+=chr(imm&0xff); continue
    if out: print('      PUTS',repr(out)); out=''
    src=f'r{b}' if b<=7 else hex(imm)
    if op in(0x6d,0x81): src=str(c if c else imm&31)
    print(f'{i:4d} {names.get(op,hex(op))} r{a}, {src}')
if out: print('      PUTS',repr(out))
