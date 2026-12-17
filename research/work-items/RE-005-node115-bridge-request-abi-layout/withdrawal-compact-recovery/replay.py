"""Compact recovery and bridge caller comparison."""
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

import csv
import json
from functools import lru_cache
from evm_keccak_ripemd_115 import Binary, keccak256_model

for start in (0x1536a90,0x44d7210,0x4526e40,0x4526230,0x44e96a0,0x4302cd0,0x46e1cb0,0x169e950,0x14cef90,0x368acd0,0x3686d90,0x36c7f70,0x422e0f0,0x36ca5b0):
    body=extent(start)
    for i in md.disasm(body,start):
        ops[i.address]=i
        if (0x1536a90<=i.address<0x1536baa or 0x1536e90<=i.address<0x1536f29 or 0x44d7210<=i.address<=0x44d74e1 or 0x44d75d9<=i.address<=0x44d7627 or 0x44d76bd<=i.address<=0x44d77c0 or 0x46e1fc0<=i.address<=0x46e201a or 0x368ad71<=i.address<=0x368ad85 or 0x422e23d<=i.address<=0x422e265 or i.address in (0x368b435,0x368b490,0x3686e68,0x3686e72,0x36c82e4,0x36ca6e1,0x36ca6e6,0x36ca91e,0x36ca925)):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==start+len(body)
rel={int(l.split()[0],16):int(l.split()[-1],16) for l in
     subprocess.check_output(['readelf','-rW',target],text=True).splitlines()
     if 'R_X86_64_RELATIVE ' in l}
for pc,dst in [(0x1536ba4,0x632b660),(0x1536cba,0x632b7b0),(0x1536db4,0x632b480),(0x4526921,0x5cda910),(0x452694f,0x5cdad40),(0x44d749a,0x36ca5b0),(0x44d72ed,0x4526e40),(0x4526e5a,0x4526230),(0x4526eec,0x154ad50),
               (0x4526fd6,0x5cda910),(0x4527007,0x5cdad40),(0x46e1d9d,0x169e950),
               (0x46e1dea,0x14ceb60),(0x46e1f92,0x5cda910),(0x46e1fc0,0x5cdad40),
               (0x44d73c1,0x1536a90)]:
    i=ops[pc]
    slot=pc+i.size+i.operands[0].mem.disp
    assert i.mnemonic=='call' and rel[slot]==dst
    print('RELATIVE',hex(pc),hex(slot),hex(dst))
def imm(pc):
    return ops[pc].operands[-1].imm
assert imm(0x4526f31)==0x4302cd0 and imm(0x44d734e)==0x46e1cb0
assert ops[0x452705c].op_str=='rdx, rcx' and ops[0x452705c].mnemonic=='cmove'
assert [imm(p) for p in (0x44e972b,0x44e973f,0x44e9743,0x44e9747,0x44e9752)]==[6,0,0,4,4]
def lit(pc,n):
    return imm(pc).to_bytes(n,'little')
agent=lit(0x14cefbf,4)+lit(0x14cefbb,1)
source=lit(0x14cf000,4)+lit(0x14ceffa,2)
connection=lit(0x14cf036,8)+lit(0x14cf043,4)
schema=agent+b'(string '+source+b',bytes32 '+connection+b')'
print('type',schema)
rc=Binary().rc_table()
@lru_cache(None)
def k(b):
    return keccak256_model(b,rc)
domains={}
with (here.parents[1]/'RE-005-node115-domain-separator/domains.tsv').open() as f:
    for row in csv.DictReader(f,delimiter='\t'):
        if row['mask']=='15' and row['name_hex']==lit(0x46e1cde,8).hex() and row['version_hex']==lit(0x46e1d02,1).hex():
            fields=bytes.fromhex(row['preimage'])
            assert k(fields).hex()==row['separator']
            domains[int(row['chain_be'],16)]=[fields[:32],fields[32:64],fields[64:96],k(fields)]
ro,=[s for s in sec if s['name']=='.rodata']
off=ro['offset']+0x7d9e60-ro['address']
prefix=data[off:off+2]
print('prefix',prefix.hex())
def read(va,n):
    pos=ro['offset']+va-ro['address']
    value=data[pos:pos+n]
    print(hex(va),value.hex())
    return value

table=0x4526247+ops[0x4526247].size+ops[0x4526247].operands[-1].mem.disp
entry=table+int.from_bytes(read(table+4*imm(0x44d72db),4),'little',signed=True)
assert entry==0x45267ed and imm(0x452688b)==0x44e96a0
assert imm(0x44d7765)==0x368acd0 and imm(0x4526ef7)==0x45270af
assert imm(0x44d727d)==0x44d730e
def word(n):
    return n.to_bytes(32,'big')
from collections import Counter
import struct
jump=ops[0x1536b39]
base=jump.address+jump.size+jump.operands[1].mem.disp
table=struct.unpack('<29i',read(base,4*(1+imm(0x1536b31))))
assert imm(0x1536f14)==0x14cca30
assert imm(0x1536bad)==imm(0x1536cc3)==0x1536f0f
def dispatch(v):
    if v<len(table):
        return {0x1536b49:imm(0x1536b49),0x1536b5f:0,0x1536b50:None}[base+table[v]]
    if v>imm(0x1536b50):
        return ~v & imm(0x1536b5a)
    return None

# Trace scalar lanes through the target's load, bswap and store sequence.
def compact(x):
    reg={}
    parts={}
    for pc,i in ops.items():
        if not 0x1536a9f<=pc<0x1536b31:
            continue
        a=i.operands[0]
        if i.mnemonic=='bswap':
            reg[a.reg]=reg[a.reg][::-1]
        elif i.mnemonic=='mov':
            b=i.operands[1]
            if a.type==1:
                pos=16+b.mem.disp
                reg[a.reg]=x[pos:pos+b.size]
            else:
                parts[a.mem.disp]=reg[b.reg]
    return b''.join(parts[j] for j in range(0x180,0x1c0,8))

counts=Counter()
inputs,expected=bytearray(),bytearray()
point=k(bytes(range(64)))[12:]
print('point hash suffix',point.hex())
for mode,suffix in enumerate((0x482133,0x482138,0x48213f,0x482146)):
    name=(read(0x44e9b7,7)+read(suffix,7 if mode else 5)).ljust(16,b'\0')
    net=imm(0x4526ee1)^int(mode==imm(0x4526eda))
    chain=imm(0x4527052 if mode==imm(0x452704b) else 0x4527057)
    for v in range(256):
        for case in range(5):
            x=bytearray(range(128))
            x[80]=v
            x[16:80]=bytes((v+i*31)%256 for i in range(64))
            x[81:88]=bytes([v^case])*7
            addr=bytearray(point)
            if case==1:
                addr[v%20]^=1<<(v%8)
            if case==3:
                x[:8]=lit(0x44d7270,8)
            if case==4:
                x[81:88]=bytes(7)
            inputs.extend(x+addr+name+bytes([mode,case==2,net]))
            out=bytearray([165]*112)
            trace=bytes([255]*97)
            stored=bytes(72)
            rid=dispatch(x[16+ops[0x1536abe].operands[1].mem.disp])
            if case==3:
                pc=0x44d730e
                out[8:16]=x[:8]
            else:
                if rid is not None:
                    abi=word(160)+x[88:108].rjust(32,b'\0')+x[108:].rjust(32,b'\0')+bytes(24)+x[:8][::-1]+bytes(24)+x[8:16][::-1]+word(17)+b'requestWithdrawal'.ljust(32,b'\0')
                    cid=k(bytes(12)+bytes([9])*20+k(bytes(abi)))
                    final=k(prefix+domains[chain][-1]+k(k(schema)+k(lit(0x452704f,1))+cid))
                    trace=bytes([rid])+compact(x)+final
                if rid is None or case==2:
                    pc=0x44d73d3
                    kind=imm(0x1536f22 if rid is None else 0x1536f0f)
                    out[8:16]=(0xfedcba9876543200|kind).to_bytes(8,'little')
                elif addr!=point:
                    pc=0x44d7482
                else:
                    pc=0x44d776e
                    stored=x[16:88]
            out[:2]=lit(pc,2)
            counts[out[:2].hex(),out[8] if pc==0x44d73d3 else '-']+=1
            expected.extend(trace+out+stored)
print('outcomes',counts)
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got==expected,(len(got),len(expected),next((i for i,(x,y) in enumerate(zip(expected,got)) if x!=y),None))
    print('opt',level,'cases',len(inputs)//167,'bytes',len(got),hashlib.sha256(got).hexdigest())
