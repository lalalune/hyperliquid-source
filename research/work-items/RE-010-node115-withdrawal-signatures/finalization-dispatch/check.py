"""Arm 47 wrapper and amount gate with a synthetic bridge slot."""
import hashlib
import struct
import sys

import capstone
sys.path.insert(0, 'tools')
import x86_115 as x

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
elf = x.load_image(expected=SHA)
print(SHA, capstone.__version__, sys.version.split()[0])
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
table = 0x609f00
slot = table+47*4
arm = table + struct.unpack_from('<i',elf.blob,elf.offset(slot))[0]
print(hex(slot),hex(arm))
for start in (0x2bda7c0,0x2c08130,0x2c02dd0,0x44d7b10):
    _, end = elf.exact_fde(start)
    offset = elf.offset(start)
    body = elf.blob[offset:offset+end-start]
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for i in md.disasm(body,start):
        if (arm <= i.address < arm+21 or 0x2c08141<=i.address<0x2c08157
            or 0x2c0841d<=i.address<0x2c084b9 or 0x2c02de0<=i.address<0x2c02ebd
            or 0x2c02f80<=i.address<0x2c02fb0 or 0x44d7b61<=i.address<0x44d7b9c
            or 0x44d7d90<=i.address<0x44d7dfa):
            print(f"{i.address:#x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
for row in elf.relocations():
    if row[0] in (0x64e7a68,0x64e6478,0x64e6ad0):
        print([hex(n) for n in row])

assert arm == 0x2bda9cb
for slot,dest in [(0x64e7a68,0x44d7b10),(0x64e6478,0x36ca5b0),(0x64e6ad0,0x3fbb2a0)]:
    assert next(r for r in elf.relocations() if r[0]==slot)[1:] == (8,dest,0)

# Start with the router registers and skip only the shared admission sequence.
def run(amount,status,patch=None):
    m = x.Machine(elf,patch)
    mem = m.memory
    mem.reset()
    out = x.STACK_TOP-512
    owner = x.HEAP_BASE
    action = owner+0x5000
    user = action+256
    mem.put_bytes(user,bytes(range(20)))
    mem.put_bytes(action,struct.pack('<Q',0xb5)+bytes(range(88)))
    mem.write(action+48,8,amount)
    mem.put_bytes(owner+96,bytes(range(12)))
    for r,v in [(x.RSP,out),(x.R13,owner),(x.R12,user),(x.R15,action)]:
        m.regs[r]=v
    m.real = {0x2c08130,0x2c02dd0}
    mem.statics[0x64e7a68] = 0x44d7b10
    calls=[]
    def state(cpu):
        ptr,bridge,payload,signer,history,time = [cpu.regs[r] for r in (x.RDI,x.RSI,x.RDX,x.RCX,x.R8,x.R9)]
        assert (bridge,payload,history)==(owner+0xba0,action+8,owner+0x3f08)
        assert mem.bytes_at(signer,20)==bytes(range(20))
        assert mem.bytes_at(time,12)==bytes(range(12))
        calls.append(status)
        mem.write(ptr,2,status)
        mem.write(ptr+2,1,0)
        cpu.regs[x.RAX]=ptr
    m.slots[0x44d7b10]=state
    pc=arm
    for _ in range(256):
        if pc==0x2c0814d:
            mem.write(m.regs[x.RSP]+96,2,0x1a2)
            pc=0x2c08422
        if pc==0x2c084b9:
            tag=mem.read(out,1)
            return tag,mem.read(out+16,2) if tag==15 else 0,len(calls)
        pc=m.step(x.decode(m.read_code,pc))
    raise AssertionError('step bound')

limit=0xccccccccccccccc
for amount in (0,limit-1,limit,2**64-1):
    for status in (0x1a2,0x9b,0x2b,0x94):
        print('case',amount,status,*run(amount,status))
for at,old,new in [(0x2c02df8,0x83,0x87),(0x2c0845f,0x74,0x75)]:
    assert elf.blob[elf.offset(at)]==old
    amount = limit if old==0x83 else 0
    changed=run(amount,0x1a2,{at:new})
    assert changed != run(amount,0x1a2)
    print('mutation',hex(at),hex(old),hex(new),changed)
