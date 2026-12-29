"""Offline static instruction model, synthetic memory only."""
import sys
from pathlib import Path
from itertools import product
from struct import pack, unpack_from
from hashlib import sha256
from collections import Counter
from subprocess import check_output
import json
import capstone
here = Path(__file__).resolve().parent
sys.path.insert(0,str(here.parents[1]/'RE-010-node115-action-delay-seconds'))
from probes import Probe, model as x, ACT, OUT, ROWS, CFG

target='a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
digest=lambda data: sha256(data).hexdigest()
image=x.load_image(expected=target)
rig=Probe(image).rig
rig.real_extra.add(0x3bf0630)
rig.set_mode(True)
m=rig.m
mem=m.memory
seed=bytes(range(112))
class Stop(Exception): pass
original=m.step
def step(ins):
    pc=original(ins)
    if pc==0x5931737:
        mem.put_bytes(m.regs[x.RDI],seed)
    if pc in (0x593174c,0x5931993):
        raise Stop(pc)
    return pc
m.step=step
def simulate(header,config,rows):
    rig.reset()
    mem.put_bytes(ACT,header)
    mem.put_bytes(CFG,config)
    mem.put_bytes(ROWS,b''.join(rows))
    try:
        m.run(0x59316a0,{x.RDI:OUT,x.RSI:ACT,x.RDX:ACT+96,x.RCX:CFG-0x43c8})
    except Stop as stop:
        slot=mem.bytes_at(m.regs[x.RSP]+64,112)
        if stop.args[0]==0x5931993:
            assert slot==mem.bytes_at(OUT,112)
        return slot
    raise AssertionError
def row(kind=2,tif=0,asset=0,end=2):
    r=bytearray(56)
    r[9],r[0],r[54]=kind,tif,end
    r[32:36]=pack('<I',asset)
    r[16:32]=pack('<QQ',1234567800000000,100)
    return bytes(r)
def vectors():
    a,i,s,e=row(),row(tif=1),row(3),row(1)
    yield from [[],[a,i],[i,a,e],[a,i,s,e],[a,s,e],[i,s,e],[s,e],[a,e],[row(end=0),a],[row(end=0),a,e]]
    for k,t in product(range(5),range(4)):
        yield [row(k,t)]
    for asset in [99999999,100000000,100000001,100000002,100000009,100000010,4294967290,4294967295]:
        yield [a,i,row(asset=asset)]
        yield [row(tif=1,asset=asset)]
def fixtures():
    for mode,bid in [(0,99),(1,99),(2,99),(3,0),(3,1),(3,50000000),(3,50000001),(3,100000001),(3,2**32-1)]:
        for cap,lo,hi,limit in [(0,.1,.4,.5),(1,.5,.1,.5),(1<<56,.1,.4,.5),(0,0,.1,0),(1,0,1,0),(0,5e-324,2e-323,1)]:
            config=pack('<Q24xddd8x',cap,lo,hi,limit)
            for rows in vectors():
                header=pack('<QQQQ48xII',len(rows),ROWS,len(rows),1<<63,mode,bid)
                yield header,config,rows
cases=list(fixtures())
print(simulate(*cases[0])[:16].hex())
payload=b''.join(h+c+b''.join(r) for h,c,r in cases)
got=check_output(['work/priority-driver'],input=payload)
assert len(got)==225*len(cases)
stats=Counter()
for j,(h,c,rows) in enumerate(cases):
    slot=simulate(h,c,rows)
    record=got[j*225:][:225]
    assert record[:112]==slot,(j,record[:16].hex(),slot[:16].hex())
    code=int.from_bytes(slot[:2],'little')
    stats[hex(code)]+=1
    output=bytearray([170]*112)
    calls=int(bool(rows))
    mode,bid=unpack_from('<II',h,80)
    if code!=418:
        output[:]=slot
    else:
        good=bool(rows and rows[0][54]!=2)
        calls+=good
        status=182 if mode==3 and bid>100000000 else 110 if not good else 113 if mode==1 else 115 if mode==2 else 418
        output[:2]=pack('<H',status)
        if status==418:
            output[8:96]=pack('<QQQ',4,65536,1)+h[24:]
        elif good:
            calls+=1
    assert record[112:]==output+bytes([calls]),(j,record[112:].hex(),output.hex(),calls)
print(sys.argv[1],len(cases),stats,digest(payload),digest(got))
start,end=image.exact_fde(0x3bf0630)
assert (start,end)==(0x3bf0630,0x3bf09b3)
raw=image.blob[image.offset(start):image.offset(end)]
built=Path('work/pri1.bin').read_bytes()
assert len(raw)==899 and raw!=built
source=Path('src/node115-order-group-admission/src/conversion/priority.rs')
result=dict(target_sha256=target,address=hex(start),size=len(raw),target_body_sha256=digest(raw),
            label='priority::check',dependency=False,offset=0,source=str(source),
            source_sha256=digest(source.read_bytes()),compiler_size=len(built),compiler_sha256=digest(built),
            raw_equal=raw==built,mask=None,compiler_hex=built.hex())
Path('work/priority.json').write_text(json.dumps(result,indent=2)+'\n', encoding="utf-8")
if sys.argv[1]=='debug':
    print(sys.version,capstone.__version__)
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    for lo,hi in [(start,end),(0x59316a0,0x593174c),(0x5931837,0x59318d1),(0x593192c,0x5931993)]:
        pc=lo
        for ins in md.disasm(image.blob[image.offset(lo):image.offset(hi)],lo):
            assert pc==ins.address
            print(hex(pc),ins.bytes.hex(),ins.mnemonic,ins.op_str)
            pc+=ins.size
        assert pc==hi
    for a in [0x458cd0,0x4592b0,0x459090]:
        print(hex(a),image.blob[a:a+8].hex(),unpack_from('<d',image.blob,a))
# Mutate the span supplied to the instruction model as if conversion's
# terminator had truncated the earlier scan. Also try leaking the raw bid.
early=leaked=0
for j,(h,c,rows) in enumerate(cases):
    expected=got[225*j:225*j+112]
    n=next((k for k,r in enumerate(rows) if r[54]==2),len(rows))
    if n<len(rows):
        early+=expected!=simulate(h[:16]+pack('<Q',n)+h[24:],c,rows)
    if h[80]!=3:
        leaked+=expected!=simulate(h[:80]+pack('<I',3)+h[84:],c,rows)
assert early and leaked
print('premature stop',early,'leaked bid',leaked)
