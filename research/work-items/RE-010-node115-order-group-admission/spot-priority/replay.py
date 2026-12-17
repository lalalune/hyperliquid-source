"""Static spot priority and first row handoff."""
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
rig.real_extra.update((0x5932490,0x3bf0630))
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
old=m.step
def step(ins):
    if ins.va==0x5932528:
        mem.put_bytes(m.regs[x.RDI],bytes(range(112)))
    if ins.va==0x59327ae:
        raise Stop(1)
    if ins.va==0x593269f:
        assert m.regs[x.RCX]==state
        raise Stop(4,mem.bytes_at(m.regs[x.RDI],112),mem.bytes_at(m.regs[x.RSI],56),
                   mem.bytes_at(m.regs[x.RDX],20))
    return old(ins)
m.step=step
def simulate():
    rig.reset()
    mem.put_bytes(x.ACT,header)
    mem.put_bytes(user,bytes([3])*20)
    mem.put_bytes(x.STR_AREA,rows)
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
    for asset,mode,side,aux,fail,kind in product(
            (10000,109999,100000000,100000002,2**32-1),(0,3),(0,1,2),
            (0,3,1<<63),(0,2,3),range(5)):
        header=pack('<QQQQQ40xII',5,x.STR_AREA,2,aux,x.STR_AREA+256,mode,1)
        rows=bytearray(range(112))
        rows[0]=rows[56]=0
        rows[9]=rows[65]=2
        rows[32:36]=pack('<I',asset)
        rows[88:92]=pack('<I',10000)
        rows[54]=side
        if kind==1: rows[65]=0
        if kind==2: rows[56]=1
        if kind==3: rows[0]=rows[56]=1
        if kind==4: rows[9]=0
        yield header,bytes(rows),0,fail
cases=list(fixtures())
payload=b''.join(h+r+bytes([d,f]) for h,r,d,f in cases)
actual=check_output(['work/spot-start-driver'],input=payload)
assert len(actual)==329*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail) in enumerate(cases):
    calls=[]
    expected=simulate()
    got=actual[329*j:329*j+329]
    assert expected==got,(j,got.hex(),expected.hex())
    stats[expected[0],expected[25:27].hex()]+=1
print(sys.argv[1],len(cases),stats,sha256(payload).hexdigest(),sha256(actual).hexdigest())
assert {key[0] for key in stats}=={1,2,3,4}
changed=0
for j,(header,rows,disabled,fail) in enumerate(cases):
    if rows[54]==2:
        rows=rows[:54]+b'\0'+rows[55:]
        calls=[]
        changed+=simulate()!=actual[329*j:329*j+329]
assert changed>0
print('sentinel flips detected',changed)
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for lo,hi in [(0x556567a,0x556568f),(0x556594b,0x55659cf),(0x5567ed6,0x5567ee6),
                  (0x5932490,0x59326a4),(0x5932711,0x59327ae),(0x5932aa3,0x5932ac4)]:
        pc=lo
        for ins in md.disasm(image.blob[image.offset(lo):image.offset(hi)],lo):
            assert ins.address==pc
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str or '-')
            pc+=ins.size
        assert pc==hi
