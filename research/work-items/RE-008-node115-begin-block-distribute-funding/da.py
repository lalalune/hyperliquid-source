"""Disassemble [start,end) of node #115 from the file via the section table (capstone)."""
import hashlib,sys,struct
from capstone import Cs,CS_ARCH_X86,CS_MODE_64
P='artifacts/node/115/hl-node'
if hashlib.sha256(open(P,'rb').read()).hexdigest()!='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('not node #115')
f=open(P,'rb'); h=f.read(64)
shoff=struct.unpack_from('<Q',h,0x28)[0]; shnum=struct.unpack_from('<H',h,0x3c)[0]
f.seek(shoff); secs=[struct.unpack('<IIQQQQIIQQ',f.read(64)) for _ in range(shnum)]
def off(va):
    for s in secs:
        if s[1]!=8 and s[3]<=va<s[3]+s[5]: return va-s[3]+s[4]
    raise SystemExit('no section %x'%va)
a,b=int(sys.argv[1],16),int(sys.argv[2],16)
f.seek(off(a)); code=f.read(b-a)
for i in Cs(CS_ARCH_X86,CS_MODE_64).disasm(code,a): print(hex(i.address),i.mnemonic,i.op_str)
