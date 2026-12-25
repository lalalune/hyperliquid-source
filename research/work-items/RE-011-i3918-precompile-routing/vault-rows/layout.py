"""Static checks on the two incoming paths to the vault row join."""
from pathlib import Path
import capstone as cs
import hashlib

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
base = 0x38e0000
body = data[base+0x6a0-4096:base+0x1051-4096]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ops = {i.address-base:i for i in md.disasm(body,base+0x6a0)}
assert sum(i.size for i in ops.values()) == len(body)
print(cs.__version__,len(ops),hashlib.sha256(body).hexdigest())
for pc in sorted(ops):
    if 0x9a1 <= pc < 0xb09 or 0xb60 <= pc < 0xbb1 or 0xc0d <= pc < 0xc2f:
        i = ops[pc]
        print(hex(i.address),i.bytes.hex(),(i.mnemonic+" "+i.op_str).rstrip())

def check(pc, mnemonic, expected, field):
    i = ops[pc]
    def value(op):
        if field == 'disp':
            return op.disp
        return (op.operands[-1].imm & ((1<<64)-1))
    assert i.mnemonic == mnemonic and value(i) == expected
    damaged = bytearray(i.bytes)
    damaged[getattr(i,field+'_offset')] ^= 1
    assert value(next(md.disasm(bytes(damaged),i.address))) != expected
    print(hex(i.address),field,hex(expected),'mutation rejected')

for pc,m,n in [(0x9a1,'movabs',2**63+1),(0xa89,'mov',20),(0xaa0,'add',184),
               (0xb96,'imul',208),(0xba1,'add',24),(0xa06,'jne',base+0xb60),
               (0xa13,'je',base+0xce5),(0xab3,'je',base+0xa80),
               (0xac2,'je',base+0xba5),(0xaee,'jb',base+0xce5),
               (0xb04,'jmp',base+0xa3c),(0xb6b,'call',0x4553090),
               (0xb72,'jne',base+0xce5),(0xb7c,'jae',base+0xce5)]:
    check(pc,m,n,'imm')
for pc,m,n in [(0x9ff,'lea',-1),(0xa3c,'lea',2032),(0xa43,'movzx',2254),
               (0xa52,'lea',-176),(0xafc,'mov',2256),(0xb78,'cmp',24),
               (0xb82,'add',16),(0xb92,'mov',8)]:
    check(pc,m,n,'disp')
assert ops[0xafc].operands[1].mem.scale == 8
assert ops[0xb8b].mnemonic == 'cmovae'
for pc,dest in [(0xa35,0x64dfb50),(0xc10,0x64e5070),(0xc29,0x64e6e90)]:
    i = ops[pc]
    assert i.address+i.size+i.disp == dest
