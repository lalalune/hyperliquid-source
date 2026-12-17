"""Static spot scale and error ownership."""
import sys
from itertools import product
from collections import Counter
from struct import pack
from hashlib import sha256
from subprocess import check_output
import capstone
sys.path.insert(0,'tools')
import action_wire_signing_digest_115 as x

target='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
image=x.load_image(expected=target)
rig=x.Rig(image)
rig.real_extra.update((0x593d7e0,0x593da30,0x5932490,0x3bf0630,0x517c040,0x46aac00,0x46aa570,0x3c07600,0x3c087b0,0x421a3c0,0x46ec470))
rig.set_mode(True)
m=rig.m
mem=m.memory
state=x.HEAP_BASE+0x1000
user=x.ACT+256
class Stop(Exception): pass
def allocate(machine):
    calls.append((1,0,machine.regs[x.RDI]))
    machine.regs[x.RAX]=0 if fail==len(calls) else x.HEAP_BASE+65536*len(calls)
def release(machine):
    assert machine.regs[x.RDX]==0
    calls.append((3,machine.regs[x.RDI],machine.regs[x.RSI]))
def cold(machine):
    assert (machine.regs[x.RDI],machine.regs[x.RSI])==(16,112)
    raise Stop(3)
for slot,dest,hook in [(0x64df480,0x6355830,allocate),(0x64df490,0x141e251,cold),(0x64df4a0,0x635de30,release)]:
    assert rig.rel[slot]==dest
    m.slots[dest]=hook
visited=set()
old=m.step
def step(ins):
    visited.add(ins.va)
    if ins.va==0x5932528:
        mem.put_bytes(m.regs[x.RDI],bytes(range(112)))
    if ins.va==0x59327ae:
        raise Stop(1)
    if ins.va==0x517c09e:
        mem.put_bytes(m.regs[x.RDI],bytes(112))
    if ins.va==0x593d8e8: raise Stop(5)
    if ins.va==0x593d90b: raise Stop(6)
    if ins.va==0x517c154:
        sp=m.regs[x.RSP]
        raise Stop(4,mem.bytes_at(m.regs[x.RBX],112),mem.bytes_at(sp+48,112),
                   pack('<QQQ',m.regs[x.RBP],mem.read(sp+32,8),mem.read(sp+56,8)))
    return old(ins)
m.step=step
def simulate():
    rig.reset()
    mem.put_bytes(x.ACT,header)
    mem.put_bytes(user,identity)
    mem.put_bytes(x.STR_AREA,rows)
    mem.put_bytes(state+0x90,bytes(1024))
    mem.put_bytes(state+0x98,pack("<QQ",state+0x800,2))
    mem.write(state+0x800,8,5)
    mem.write(state+0x820,8,7)
    index=rows[32]-16
    mem.write(state+0x808,8,1)
    mem.write(state+0x828,8,2)
    tokens=state+0x10000
    mem.put_bytes(state+0xb0,pack('<QQ',tokens,count))
    mem.write(tokens+(5+2*index)*344+72,1,base)
    mem.write(tokens+(1+index)*344+73,1,quote)
    mem.put_bytes(state+0x43c8,bytes(64))
    mem.write(state+0x4e1c,1,disabled)
    try:
        ret=m.run(0x55650b0,{x.RDI:x.OUT,x.RSI:state,x.RDX:user,x.RCX:x.ACT})
        assert ret==x.OUT
        ptr=mem.read(x.OUT+8,8)
        result=b'\2'+mem.bytes_at(x.OUT,24)+mem.bytes_at(ptr,112)
    except Stop as s:
        result=bytes([s.args[0]])+b"".join(s.args[1:])
    return result.ljust(257,b'\0')+b''.join(pack('<QQQ',*c) for c in calls).ljust(72,b'\0')

def fixtures():
    maximum=2**64-1
    for base,gap in product([*range(10),245],range(-1,11)):
        quote=base+gap
        if quote<0: continue
        p=10**max(0,8-gap)
        q=10**max(0,8-base)
        def edge(step):
            return sorted({0,1,step-1,step,step+1,maximum//step*step,maximum,2**32-1,2**32})
        pairs=[(v,1) for v in edge(p)]+[(3*p,v) for v in edge(q)]
        for j,(price,size) in enumerate(pairs):
            index=j%2
            header=pack('<QQQQQ40xII',5,x.STR_AREA,2,3,x.STR_AREA+256,0,1)
            rows=bytearray(range(112))
            rows[9]=2
            rows[16:36]=pack('<QQI',price,size,10000+index)
            rows[54]=1
            for count,fail in [(8,0)]+([(8,3),(1,0),(5,0)] if j==0 else []):
                yield header,bytes(rows),0,fail,bytes([3])*20,base,quote,count
cases=list(fixtures())
payload=bytes(160)+b''.join(h+r+bytes([d,f])+i+bytes([b,q,c,0]) for h,r,d,f,i,b,q,c in cases)
actual=check_output(['work/spot-scale-driver'],input=payload)
assert len(actual)==329*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail,identity,base,quote,count) in enumerate(cases):
    calls=[]
    expected=simulate()
    got=actual[329*j:329*j+329]
    assert expected==got,(j,base,quote,got.hex(),expected.hex())
    stats[expected[0],expected[25:27].hex() if expected[0]==2 else "-"]+=1
print(sys.argv[1],len(cases),stats,sha256(payload).hexdigest(),sha256(actual).hexdigest())
assert {key[0] for key in stats}=={2,3,4,5,6}
assert {0x593d8bd,0x593d8cb,0x593da88,0x593dacc,0x517c320,0x55659c0} <= visited
wrong=0
for j in range(len(cases)):
    record=actual[329*j:329*j+329]
    if record[:1]==bytes([2]) and record[25:27]==pack('<H',0x6a):
        wrong+=record[33:41]!=pack('<Q',1)
assert wrong>0
print("stale resolver quotient detected",wrong)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    for pc in sorted(visited):
        if 0x517c040<=pc<0x517c84d or 0x593d7e0<=pc<0x593db22:
            pos=image.offset(pc)
            ins=next(md.disasm(image.blob[pos:pos+15],pc))
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str or '-')
