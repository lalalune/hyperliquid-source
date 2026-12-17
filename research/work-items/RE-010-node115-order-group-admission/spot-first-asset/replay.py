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
rig.real_extra.update((0x5932490,0x3bf0630,0x517c040,0x46aac00,0x46aa570,0x3c07600,0x3c087b0,0x421a3c0,0x46ec470))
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
    if ins.va==0x517c112:
        assert m.regs[x.RCX]==state+0x90
        raise Stop(4,mem.bytes_at(m.regs[x.RBX],112),mem.bytes_at(m.regs[x.RDI],112),
                   pack('<QQ',m.regs[x.RDX],m.regs[x.RSI]))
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
    for asset,side,aux,fail,identity in product(
            (10000,10001,10002,109999,100000000,100000002,2**32-1),(0,1),
            (0,3,1<<63),(0,2,3),keys+[bytes([k[0]^1])+k[1:] for k in keys]+[bytes([3])*20]):
        header=pack('<QQQQQ40xII',5,x.STR_AREA,2,aux,x.STR_AREA+256,0,1)
        rows=bytearray(range(112))
        rows[32:36]=pack('<I',asset)
        rows[54]=side
        yield header,bytes(rows),0,fail,identity
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
md.detail=True
parts=[]
for ins in md.disasm(image.blob[image.offset(0x421a3c0):image.offset(0x421a51b)],0x421a3c0):
    if ins.mnemonic=='pcmpeqb':
        a=ins.address+ins.size+ins.disp
        parts.append(image.blob[a:a+16])
assert len(parts)==16 and all(not any(t[4:]) for t in parts[::2])
keys=[h+t[:4] for h,t in zip(parts[1::2],parts[::2])]
assert len(set(keys))==8
cases=list(fixtures())
payload=b"".join(keys)+b''.join(h+r+bytes([d,f])+i for h,r,d,f,i in cases)
actual=check_output(['work/spot-asset-driver'],input=payload)
assert len(actual)==329*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail,identity) in enumerate(cases):
    calls=[]
    expected=simulate()
    got=actual[329*j:329*j+329]
    assert expected==got,(j,got.hex(),expected.hex())
    stats[expected[0],expected[25:27].hex() if expected[0]==2 else "-"]+=1
print(sys.argv[1],len(cases),stats,sha256(payload).hexdigest(),sha256(actual).hexdigest())
assert {key[0] for key in stats}=={2,3,4}
assert {0x46aac00,0x46aa570,0x421a3c0,0x3c07600,0x3c087b0,0x46ec470,
        0x517c112,0x517c319,0x517c2b4,0x59328c5,0x55659c0} <= visited
wrong_source=wrong_side=0
for j,(header,rows,disabled,fail,identity) in enumerate(cases):
    record=actual[329*j:329*j+329]
    if record[0]==2:
        tail=bytes(range(2,112)) if record[25:27]==pack('<H',0x195) else bytes(110)
        wrong_source+=record[27:137]!=tail
    if identity in keys and rows[54]==0:
        rows=rows[:54]+b'\1'+rows[55:]
        calls=[]
        wrong_side+=simulate()!=record
assert wrong_source==stats[2,'9501']+stats[2,'9c01'] and wrong_side==144
print('wrong scratch source detected',wrong_source,'side flips detected',wrong_side)
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    for pc in sorted(visited):
        if 0x517c040<=pc<0x517c84d or 0x593269f<=pc<0x5932ac4 or 0x46aac00<=pc<0x46aae2e:
            pos=image.offset(pc)
            ins=next(md.disasm(image.blob[pos:pos+15],pc))
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str or '-')
