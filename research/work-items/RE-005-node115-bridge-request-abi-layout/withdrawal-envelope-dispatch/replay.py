"""Static controls for the paired withdrawal continuation."""
import hashlib
from pathlib import Path
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import eh_frame_records

here = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
digest = hashlib.sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3917 node #115", digest)
sec = sections(data)
text = next(s for s in sec if s["name"] == ".text")
_, fdes = eh_frame_records(data, sec)
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ops = {}
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

import struct
def ro(va,n):
    s,= [s for s in sec if s['name']=='.rodata']
    assert s['address']<=va<=s['address']+s['size']-n
    start=s['offset']+va-s['address']
    raw=data[start:start+n]
    print(hex(va),raw.hex())
    return raw
for start in [0x44d7210,0x46e1cb0,0x14ceb60]:
    body=extent(start)
    for i in md.disasm(body,start):
        ops[i.address]=i
        if (0x46e1d9d<=i.address<0x46e2146 or 0x44d734e<=i.address<=0x44d73d8
                or 0x14ceba6<=i.address<=0x14cebe3):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==start+len(body)
def rip(site):
    i=ops[site]
    return site+i.size+i.operands[-1].mem.disp
def imm(site):
    return ops[site].operands[-1].imm
assert imm(0x44d734e)==0x46e1cb0
rels=subprocess.check_output(['readelf','-rW',target],text=True)
for site in (0x46e1d9d,0x46e1dea,0x46e1f92,0x46e1fc0,0x44d73c1):
    slot=rip(site)
    line,=[l for l in rels.splitlines() if l.startswith(f'{slot:016x} ')]
    print(hex(site),line.strip())
    assert 'R_X86_64_RELATIVE' in line
    if site==0x46e1dea:
        assert int(line.split()[-1],16)==0x14ceb60
assert imm(0x46e1df0)==1 and ops[0x46e1df5].mnemonic=='jne' and imm(0x46e1df5)==0x46e1e83
assert ops[0x46e1e54].mnemonic=='cmovs' and imm(0x46e1e4f)==5
sign=imm(0x46e1e3f)%(1<<64)
assert sign==1<<63
base=rip(0x46e1e61)
dest=[base+x for x in struct.unpack('<6i',ro(base,24))]
print('destinations',list(map(hex,dest)))
assert dest[5]==0x46e20ff
messages=[]
for site in dest[:5]:
    assert ops[site].op_str.startswith('r14d, ') and ops[site+6].mnemonic=='lea'
    messages.append(ro(rip(site+6),imm(site)))
prefix=ro(rip(0x46e1e9d),imm(0x46e1ea9))
assert imm(0x46e1ebf)==imm(0x46e1ed5)==imm(0x46e1fb8)==32
assert imm(0x46e1ee8)==3 and imm(0x46e1eed)==0x44e5db0
assert [ops[x].operands[1].mem.disp for x in (0x46e1eb2,0x46e1ec8)]==[0x250,0x130]
def fixture(case,bit,mut=''):
    d=bytearray(range(32))
    r=bytearray(range(100,133))
    r[0]=int(case!=0)
    x=sign+max(case-1,0) if case<=8 else [0,sign-1,2*sign-1][case-9]
    r[8:16]=x.to_bytes(8,'little')
    if bit<256:
        d[bit//8]^=1<<(bit%8)
    elif bit<520:
        r[bit//8-32]^=1<<(bit%8)
    env,fmt,msg,frame,recv,out=[bytearray([165 if n==112 else 0]*n) for n in (66,24,54,33,32,112)]
    valid=True
    if r[0]!=1:
        env=prefix+(d+r[1:] if mut!='order' else r[1:]+d)
        recv=bytes(a^b for a,b in zip(d,r[1:]))
        frame[1:]=recv
        out[:]=bytes([7])*112
    else:
        x=int.from_bytes(r[8:16],'little')
        index=x^sign if x>=sign else (0 if mut=='fallback' else 5)
        if index<5:
            m=messages[(index+(mut=='table'))%5]
            msg[:len(m)]=m
            frame[8:32]=m[:24]
        elif index==5:
            fmt=r[8:32]
            frame[8:32]=fmt
        else:
            valid=False
        if valid:
            frame[0]=1
            out[:2]=imm(0x44d73d3).to_bytes(2,'little')
            out[8:16]=frame[8:16]
    return env+fmt+msg+bytes([valid])+frame+recv+out
def stream(m=''):
    return b''.join(fixture(c,i,m) for c in range(12) for i in range(521))
expected=stream()
for level in [0,3]:
    actual=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'])
    assert actual==expected
    print(level,6252,len(actual),hashlib.sha256(actual).hexdigest())
    for m in ['fallback','order','table']:
        diff=sum(a!=b for a,b in zip(actual,stream(m)))
        assert diff
        print(m,diff)
