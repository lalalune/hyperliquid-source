"""Replay the delay product through the adjusted-clock expiry decision."""
import sys, struct
from pathlib import Path
sys.path.insert(0, 'tools')
import action_wire_signing_digest_115 as cpu
from action_wire_signing_digest_115 import RSP, RBP, R14, R12, R15, RDI

SHA='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image=cpu.load_image(expected=SHA)
rig=cpu.Rig(image)
m=rig.m
print(SHA, sys.version.split()[0])
for slot, fn in [(0x64e0f70,0x15ed960),(0x64e0f78,0x162a9a0),(0x64e0aa0,0x16290d0)]:
    assert rig.rel[slot]==fn
    print(hex(slot), *map(hex,image.exact_fde(fn)))
rig.real_extra.update((0x15ed960,0x162a9a0,0x16290d0))
rig.set_mode(True)
sp=cpu.STACK_TOP-0x1000
def run(delay, clock, words):
    rig.reset()
    mem=m.memory
    m.regs[RSP],m.regs[RBP],m.regs[R14]=sp,cpu.ACT,cpu.OUT
    mem.put_bytes(cpu.ACT+96,struct.pack('<iII',*clock))
    mem.put_bytes(sp+64,struct.pack('<QQ',*reversed(words)))
    m.xmm[3]=cpu.to_bits(delay)
    pc=0x3becf7a
    for _ in range(1500):
        if pc==0x3bed7fe:
            assert mem.read(cpu.OUT,1)==15
            return 'direct'
        if pc in (0x3bed271,0x3bece0c):
            if pc==0x3bece0c:
                assert mem.read(cpu.OUT+16,2)==208 and m.regs[0]&255==16
            return ('expired' if pc==0x3bece0c else 'deferred')+' '+' '.join(str(m.regs[r]&0xffffffff) for r in (R12,R15,RDI))
        if pc in (0x3bed01c,0x3bed024):
            pc+=5
            continue
        if pc == 0x15eda7e:
            assert m.read_code(pc,6).hex()=="480fa5c731f6"
            shift=m.regs[cpu.RCX]%64
            m.regs[RDI]=((m.regs[RDI]<<shift)|(m.regs[0]>>(64-shift)))%2**64
            pc+=4
            continue
        if pc not in m.cache:
            m.cache[pc]=cpu.decode(m.read_code,pc)
        pc=m.step(m.cache[pc])
    raise ValueError('step limit')

import capstone, hashlib
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
print(capstone.__version__)
for start in (0x2c69220,0x3becda0):
    _,end=image.exact_fde(start)
    data=m.read_code(start,end-start)
    print(hex(start),hex(end),hashlib.sha256(data).hexdigest())
    for i in md.disasm(data,start):
        if (0x3bece14<=i.address<=0x3bece4c or 0x3becf75<=i.address<0x3bed271 or i.address in
            (0x3bece4c,0x3bece9c,0x2c69574,0x2c69744,0x2c69434,0x2c69556,0x3bed7e8)):
            print(hex(i.address),i.bytes.hex(),(i.mnemonic+' '+i.op_str).rstrip())

lines=[]
for clock in ((0xf6401a,8,999999),(0xf6401a,86399,999999999),(0xf6401a,0,0),
              (2147473118,86399,999999999),(0xf6401a,8,500000),(0xf6401a,8,0)):
    for delay in (0.,0.0000000001,0.0000000005,0.0005,0.25,0.4,1.125,4.,86400.75,1e10):
        for words in ((0,0),(1,0),(1,8249),(1,8250),(1,86400000),(1,2**64-1)):
            result=run(delay,clock,words)
            lines.append(' '.join(map(str,(*clock,delay,*words,result))))
Path(__file__).with_name('cases.txt').write_text('\n'.join(lines)+'\n', encoding="utf-8")
print(len(lines),'cases')
for at, args in [(0x3bed261,(.25,(0xf6401a,8,0),(1,8250))),
                 (0x3bed1be,(.25,(0xf6401a,8,0),(0,0)))]:
    expected=run(*args)
    original=m.cache.pop(at)
    byte=at+int(at==0x3bed1be)
    m.patches[byte]=m.read_code(byte,1)[0]^1
    changed=run(*args)
    assert expected!=changed
    print(hex(at),expected,'->',changed)
    m.patches.clear()
    m.cache[at]=original
fallback=m.read_code(0x4679d0,12)
print('0x4679d0',fallback.hex())
assert struct.unpack('<iII',fallback)==(2147473118,86399,999999999)
