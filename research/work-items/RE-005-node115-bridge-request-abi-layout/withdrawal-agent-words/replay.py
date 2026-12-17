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
from capstone.x86 import X86_OP_REG, X86_OP_MEM

for start in (0x46e1cb0,0x14ceb60,0x14cef90,0x169f9c0,0x169e350,0x169df80):
    body=extent(start)
    for i in md.disasm(body,start):
        ops[i.address]=i
        if (0x14ceb60<=i.address<=0x14cee95 or 0x169f9c0<=i.address<=0x169fa72
            or 0x16a00ce<=i.address<=0x16a01e3 or 0x169df80<=i.address<=0x169e027
            or 0x46e1de2<=i.address<=0x46e1df0 or 0x169e350<=i.address<=0x169e376):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==start+len(body)
rel={int(l.split()[0],16):int(l.split()[-1],16) for l in
     subprocess.check_output(['readelf','-rW',target],text=True).splitlines()
     if 'R_X86_64_RELATIVE ' in l}
for site,dst in [(0x46e1dea,0x14ceb60),(0x14ceb93,0x14cef90),(0x14cec9b,0x169f9c0),
                 (0x14cecf5,0x169f9c0),(0x14ced78,0x169e350),(0x16a016b,0x5cda910),
                 (0x16a0199,0x5cdad40),(0x14cee1e,0x5cda910),(0x14cee4c,0x5cdad40)]:
    i=ops[site]
    slot=site+i.size+i.operands[0].mem.disp
    assert i.mnemonic=='call' and rel[slot]==dst
    print('RELATIVE',hex(site),hex(slot),hex(dst))
for site,index,dst in [(0x169f9e2,0,0x169f9f2),(0x169f9e2,5,0x16a00ce),(0x169dfa3,4,0x169dfd4)]:
    i=ops[site]
    base=site+i.size+i.operands[1].mem.disp
    ro,=[s for s in sec if s['name']=='.rodata']
    off=base+index*4-ro['address']+ro['offset']
    assert base+struct.unpack_from('<i',data,off)[0]==dst
    print('dispatch',hex(base),index,data[off:off+4].hex(),hex(dst))

# Extract the four qword position maps from actual register transfers.
def permutation(lo,hi,src,dst):
    regs={}
    out={}
    for pc,i in ops.items():
        if not lo<=pc<=hi:
            continue
        if i.mnemonic=='bswap':
            reg=i.operands[0].reg
            regs[reg]=regs[reg][::-1]
        if i.mnemonic!='mov':
            continue
        a,b=i.operands
        if b.type==X86_OP_MEM and i.reg_name(b.mem.base)==src and b.size==8:
            regs[a.reg]=list(range(b.mem.disp,b.mem.disp+8))
        if a.type==X86_OP_MEM and i.reg_name(a.mem.base)==dst and b.type==X86_OP_REG and b.reg in regs:
            out[a.mem.disp]=regs[b.reg]
    order=sum((out[k] for k in sorted(out)),[])
    assert len(order)==32 and len(set(order))==32
    return [n-min(order) for n in order]

maps=[permutation(*args) for args in [
    (0x14ceb99,0x14cec34,'rsp','rsp'),
    (0x16a019f,0x16a01df,'rsp','rbx'),
    (0x169fa33,0x169fa6b,'rsp','rbx'),
    (0x169dfd4,0x169e01b,'rsi','rax')]]
print('maps',maps)
assert all(m==list(reversed(range(32))) for m in maps)
def pack(words):
    return bytes(w[m[k]] for w,m in zip(words,maps) for k in maps[3])
assert ops[0x14ced70].operands[1].imm==3
inputs=bytearray()
oracle=bytearray()
count=0
for tag in (0,1,2):
    for length in (0,1,31,32,97):
        for bit in range(777):
            x=bytearray([tag,*range(1,98)])
            x[97]=length
            if bit<776:
                x[bit//8]^=1<<(bit%8)
            inputs.extend(x)
            count+=1
            if x[0]==1:
                reply=b'\1'+bytes(7)+x[8:32]+bytes(1)
                h=int.from_bytes(x[8:16],'little')
                conv=reply if h<2**63 or h==2**63+5 else (
                    b'\1'+bytes(7)+bytes([7])*24+b'\0' if h<2**63+5 else bytes([255])*33)
            else:
                words=[x[1:33],x[65:97],x[33:65]]
                frame=pack(words)
                oracle.extend(x[98-length:]+frame)
                reply=conv=b'\0'+frame[23:55]
            oracle.extend(reply+conv)
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got==oracle
    print('opt',level,'cases',count,'bytes',len(got),hashlib.sha256(got).hexdigest())
    for pos in (0,32,64,96,129):
        bad=oracle.copy()
        bad[66+pos]^=1
        assert bad!=got
    assert got[66:162]!=got[98:130]+got[66:98]+got[130:162]
    assert got[66:98]!=got[66:98][::-1]
    print('rejected changes in each word, reply and conversion')
