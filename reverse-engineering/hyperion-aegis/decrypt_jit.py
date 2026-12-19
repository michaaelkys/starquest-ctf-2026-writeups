import lief,sys,capstone
b=lief.parse(sys.argv[1])
enc=bytes(b.get_content_from_virtual_address(0x34a0,0x690))
out=bytearray();a=0x5a
for i,c in enumerate(enc):
    out.append(c^(a&0xff)); a=(37*a+13+i)&0xffffffff
open('jit.bin','wb').write(out)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
for ins in md.disasm(bytes(out),0): print(f"{ins.address:4x} {ins.mnemonic} {ins.op_str}")
