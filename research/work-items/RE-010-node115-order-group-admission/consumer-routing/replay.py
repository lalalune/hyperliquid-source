"""Compare the outer consumer through rejection or the spot call."""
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
rig.real_extra.update((0x59316a0,0x3bf0630))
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
def convert(machine):
    slot=machine.regs[x.RDI]
    assert mem.bytes_at(machine.regs[x.RSI],56)==rows[:56]
    mem.write(slot,2,418)
    mem.put_bytes(slot+8,pack('<QQQBB',1,1,0,0,2))
    mem.put_bytes(slot+40,pack('<QQBB17x',12345678,0,1,0))
def grow(machine):
    vector=machine.regs[x.RDI]
    assert mem.read(vector,8)==0
    calls.append((1,0,288))
    mem.put_bytes(vector,pack('<QQ',4,x.HEAP_BASE+65536))
m.calls[0x517b760]=convert
assert rig.rel[0x64e8130]==0x5962af0
m.slots[0x5962af0]=grow
old=m.step
def step(ins):
    if ins.va==0x5565196:
        slot=m.regs[x.RSP]+128
        raise Stop(4,mem.bytes_at(slot,112),mem.bytes_at(mem.read(slot+16,8),72*mem.read(slot+24,8)))
    if ins.va==0x5931737:
        mem.put_bytes(m.regs[x.RDI],bytes(range(112)))
    if ins.va in (0x556567a,0x5565181):
        assert m.regs[x.RCX]==state
        assert mem.bytes_at(m.regs[x.RSI],88)==header
        assert mem.bytes_at(m.regs[x.RDX],20)==bytes([3])*20
        if ins.va==0x556567a:
            raise Stop(1)
    return old(ins)
m.step=step
def simulate():
    rig.reset()
    mem.put_bytes(x.ACT,header)
    mem.put_bytes(user,bytes([3])*20)
    mem.put_bytes(x.STR_AREA,rows)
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
    for n,extra,aux,disabled,fail in product(range(3),(0,4),(0,3,1<<63),(0,1,255),range(4)):
        for asset in ([0] if not n else [0,9999,10000,109999,110000,99999999,100000000,2**32-1]):
            header=pack('<QQQQQ40xII',n+extra,x.STR_AREA,n,aux,x.STR_AREA+256,3,1)
            rows=bytearray(112)
            rows[32:36]=pack('<I',asset)
            rows[88:92]=pack('<I',0 if asset>=10000 else 10000)
            if n==2:
                rows[9]=2
            yield header,bytes(rows),disabled,fail
    for n,extra,disabled in product([1,2],[0,4],[0,1,255]):
        header=pack('<QQQQ56x',n+extra,x.STR_AREA,n,1<<63)
        row=pack('<9xB6xQQ24x',2,1234567800000000,100)
        yield header,row*2,disabled,0
cases=list(fixtures())
payload=b''.join(h+r+bytes([d,f]) for h,r,d,f in cases)
actual=check_output(['work/consumer-driver'],input=payload)
assert len(actual)==329*len(cases)
stats=Counter()
for j,(header,rows,disabled,fail) in enumerate(cases):
    calls=[]
    expected=simulate()
    got=actual[329*j:329*j+329]
    assert expected==got,(j,got.hex(),expected.hex())
    stats[expected[0],expected[25:27].hex()]+=1
print(sys.argv[1],len(cases),stats,sha256(payload).hexdigest(),sha256(actual).hexdigest())
# Perturb the unsigned partition at each boundary and reverse ownership order.
wrong_route=wrong_order=0
for j,(header,rows,disabled,fail) in enumerate(cases):
    record=actual[329*j:329*j+329]
    if header[16] and header[80]==3 and not fail:
        asset=int.from_bytes(rows[32:36],'little')
        if asset in (9999,10000,109999,110000,99999999,100000000):
            rows=rows[:32]+pack('<I',asset-1 if asset%10==0 else asset+1)+rows[36:]
            calls=[]
            wrong_route+=simulate()!=record
    if record[0]==2 and any(record[281:305]):
        changed=record[:257]+record[281:305]+record[257:281]+record[305:]
        wrong_order+=changed!=record
assert wrong_route==216 and wrong_order>0
print('boundary flips detected',wrong_route,'swapped allocator events detected',wrong_order)
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for lo,hi in [(0x55650b0,0x5565196),(0x5565453,0x556567f),
                  (0x55659cf,0x5565a4d),(0x5567ec4,0x5567ed6),
                  (0x5931993,0x59319c3),(0x59322c7,0x59322e8)]:
        pc=lo
        for ins in md.disasm(image.blob[image.offset(lo):image.offset(hi)],lo):
            assert ins.address==pc
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str)
            pc+=ins.size
        assert pc==hi
