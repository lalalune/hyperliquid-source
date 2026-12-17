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
rig.real_extra.update((0x5af1ba0,0x593d7e0,0x593da30,0x5932490,0x3bf0630,0x517c040,0x46aac00,0x46aa570,0x3c07600,0x3c087b0,0x421a3c0,0x46ec470))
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
    pc=ins.va
    sp=m.regs[x.RSP]
    if pc==0x517c25e:
        variant=pack('<QB',m.regs[x.RBP],m.regs[12]>>56)
        if rows[9]==2:
            # Only the first byte is active on this arm.
            variant=variant[:1]+bytes(8)
        raise Stop(4,mem.bytes_at(m.regs[x.RBX],112),mem.bytes_at(sp+48,112),
                   pack('<QQQ',m.regs[15],mem.read(sp+32,8),mem.read(sp+40,8)),variant)
    if pc==0x5af1d39: trace.append(40)
    if pc in (0x5af1bcd,0x5af1ce4,0x5af1d16,0x5af1d54,0x5af1d71,0x5af1d8d):
        a,b=m.regs[x.RDI],m.regs[x.RSI]
        if pc==0x5af1bcd:
            assert a==state+128
            trace.append(10+b)
            value=mode==0
        elif pc==0x5af1ce4:
            assert a==state+0x1588 and mem.bytes_at(b,20)==identity
            trace.append(20)
            value=mode!=1
        elif pc==0x5af1d16:
            trace.append(30+b)
            value=1 if mode==2 else 2 if mode in (3,4) else 0
        elif pc==0x5af1d54:
            trace.append(50+b)
            value=mode==5
        elif pc==0x5af1d71:
            trace.append(60+mem.read(b,8))
            value=0 if mode==6 else state+0x8000
            mem.write(state+0x8000,8,2**64-1 if mode==10 else 11)
        else:
            trace.append(70+b)
            value=mode!=7
        m.regs[x.RAX]=int(value)
        return ins.next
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
    mem.write(state+0x1588,8,0)
    mem.write(state+0x2a8,1,int(mode==3))
    mem.put_bytes(state+0x43c8,bytes(64))
    mem.write(state+0x4e1c,1,disabled)
    try:
        ret=m.run(0x55650b0,{x.RDI:x.OUT,x.RSI:state,x.RDX:user,x.RCX:x.ACT})
        assert ret==x.OUT
        ptr=mem.read(x.OUT+8,8)
        result=b'\2'+mem.bytes_at(x.OUT,24)+mem.bytes_at(ptr,112)
    except Stop as s:
        result=bytes([s.args[0]])+b"".join(s.args[1:])
    return result.ljust(265,b'\0')+b''.join(pack('<QQQ',*c) for c in calls).ljust(72,b'\0')+bytes(trace).ljust(8,b'\0')

def fixtures():
    header=pack('<QQQQQ40xII',5,x.STR_AREA,2,3,x.STR_AREA+256,0,1)
    for mode,tag,client,side in product(range(11),range(3),range(3),range(2)):
        for j,lots in enumerate([0,1,5,6,2**63-1,2**63,2**64-1]):
            index=j%2
            for trigger in [0,101,100,0x102030405060708*100]:
                row=bytearray(range(112))
                row[:10]=pack('<QBB',trigger,0xab,tag)
                row[16:36]=pack('<QQI',700,lots,10000+index)
                row[36]=int(client!=0)
                if client==1: row[37:53]=bytes(16)
                row[54]=side
                yield header,bytes(row),0,0,bytes([3])*20,8,14,8,mode
cases=list(fixtures())
payload=bytes(160)+b''.join(h+r+bytes([d,f])+i+bytes([b,q,c,t]) for h,r,d,f,i,b,q,c,t in cases)
actual=check_output(['work/spot-trigger-driver'],input=payload)
assert len(actual)==345*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail,identity,base,quote,count,mode) in enumerate(cases):
    trace=[]
    calls=[]
    expected=simulate()
    got=actual[345*j:345*j+345]
    assert expected==got,(j,base,quote,got.hex(),expected.hex())
    stats[expected[0],expected[25:27].hex() if expected[0]==2 else "-"]+=1
print(sys.argv[1],len(cases),stats,sha256(payload).hexdigest(),sha256(actual).hexdigest())
assert {key[0] for key in stats}=={2,4}
assert {0x517c38f,0x517c7ca,0x517c453,0x517c25e,0x5af1da1,0x5af1d43} <= visited
wrong=sum(actual[i+25:i+27]==pack('<H',0x84) and actual[i+27:i+33]!=bytes(6)
          for i in range(0,len(actual),345))
assert wrong>0
print("wrong client error scratch detected",wrong)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    for pc in sorted(visited):
        if 0x517c040<=pc<0x517c84d or 0x5af1ba0<=pc<0x5af1dd6:
            pos=image.offset(pc)
            ins=next(md.disasm(image.blob[pos:pos+15],pc))
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str or '-')
