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

import csv
import json
from functools import lru_cache
from evm_keccak_ripemd_115 import Binary, keccak256_model

for start in (0x44d7210,0x4526e40,0x4526230,0x44e96a0,0x4302cd0,0x46e1cb0,0x169e950,0x14cef90):
    body=extent(start)
    for i in md.disasm(body,start):
        ops[i.address]=i
        if (0x45267ed<=i.address<=0x4526960 or 0x44d7270<=i.address<=0x44d74c3 or 0x44d7730<=i.address<=0x44d77c5 or 0x44e96ca<=i.address<=0x44e9781 or 0x44d72db<=i.address<=0x44d73c1 or 0x4526e40<=i.address<=0x45270b6
                or 0x46e1cb0<=i.address<=0x46e1dea or 0x14cefbb<=i.address<=0x14cf0ba):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==start+len(body)
rel={int(l.split()[0],16):int(l.split()[-1],16) for l in
     subprocess.check_output(['readelf','-rW',target],text=True).splitlines()
     if 'R_X86_64_RELATIVE ' in l}
for pc,dst in [(0x4526921,0x5cda910),(0x452694f,0x5cdad40),(0x44d749a,0x36ca5b0),(0x44d72ed,0x4526e40),(0x4526e5a,0x4526230),(0x4526eec,0x154ad50),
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
inputs,expected=bytearray(),bytearray()
limit=imm(0x44d7270)
base=bytes(range(128))
for mode,suffix in enumerate((0x482133,0x482138,0x48213f,0x482146)):
    name=read(0x44e9b7,7)+read(suffix,7 if mode else 5)
    selector=imm(0x4526ee1)^int(mode==imm(0x4526eda))
    canonical=(bytes.fromhex(read((0x466f1b,0x466ee3)[mode-2],42).decode()[2:])
               if mode>=2 else bytes(range(mode,mode+20)))
    for case in range(9):
        # Empty-equivalent outer miss, inner miss, and competing reply paths.
        net=selector^int(case==1)
        key=bytearray(name.ljust(16,b'\0'))
        if case==2:
            key[-1]^=128
        address=bytes(20) if case==8 else canonical
        for bit in [-3,-2,-1,*range(0,128*8,9)]:
            x=bytearray(base)
            if bit<0:
                x[:8]=(limit+bit+2).to_bytes(8,'little')
            else:
                x[bit//8]^=1<<(bit%8)
            amount=int.from_bytes(x[:8],'little')
            inputs.extend(x+bytes([mode,case,net])+key+address)
            tag=count=called=later=0
            request=final=bytes(32)
            out=bytearray([165]*112)
            stored=bytes(104)
            def write(pc):
                out[:2]=imm(pc).to_bytes(2,'little')
            if amount>=limit:
                write(0x44d730e)
                out[8:16]=x[:8]
            else:
                abi=word(160)+x[88:108].rjust(32,b'\0')+x[108:].rjust(32,b'\0')+word(amount)+word(int.from_bytes(x[8:16],'little'))+word(17)+b'requestWithdrawal'.ljust(32,b'\0')
                request=k(bytes(abi))
                count=1
                if net!=selector or key!=name.ljust(16,b'\0'):
                    tag=1
                else:
                    chain=imm(0x4527052 if mode==imm(0x452704b) else 0x4527057)
                    cid=k(bytes(12)+address+request)
                    structure=k(k(schema)+k(lit(0x452704f,1))+cid)
                    final=k(prefix+domains[chain][-1]+structure)
                    count=10
                    called=1
                    if case==3:
                        write(0x44d73d3)
                        out[8:16]=final[:8]
                    elif case==4:
                        write(0x44d7482)
                    else:
                        later=1
                        if case==5:
                            out=bytearray(b'\xa2\x02'+b'\x85'*110)
                        elif case==6:
                            write(0x44d77c0)
                        else:
                            write(0x44d776e)
                            tag=2 if case==7 else 3
                            if tag==3:
                                stored=b'\x85'*32+x[16:88]
            expected.extend(bytes([tag,count,called,later])+request+final+out+stored)
assert len(expected)==len(inputs)//167*284
from collections import Counter
print('outcomes',Counter(expected[::284]),'hash calls',Counter(expected[1::284]))
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got==expected,(len(got),len(expected),next((i for i,(x,y) in enumerate(zip(expected,got)) if x!=y),None))
    print('opt',level,'cases',len(inputs)//167,'bytes',len(got),hashlib.sha256(got).hexdigest())
