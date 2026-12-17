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

for start in (0x44d7210,0x4526e40,0x4526230,0x44e96a0,0x4302cd0,0x46e1cb0,0x169e950,0x14cef90,0x368acd0,0x3686d90,0x36c7f70,0x422e0f0,0x36ca5b0):
    body=extent(start)
    for i in md.disasm(body,start):
        ops[i.address]=i
        if (0x44d7270<=i.address<=0x44d74e1 or 0x44d75d9<=i.address<=0x44d7627 or 0x44d76bd<=i.address<=0x44d77c0 or 0x46e1fc0<=i.address<=0x46e201a or 0x368ad71<=i.address<=0x368ad85 or 0x422e23d<=i.address<=0x422e265 or i.address in (0x368b435,0x368b490,0x3686e68,0x3686e72,0x36c82e4,0x36ca6e1,0x36ca6e6,0x36ca91e,0x36ca925)):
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
import staking_snapshot_members115 as m
from collections import Counter

oracle = m.Members(m.Image(data))
def disp(pc, idx=0):
    return ops[pc].operands[idx].mem.disp

jump = 0x44d72f7 + ops[0x44d72f7].size + disp(0x44d72f7, 1)
assert jump + int.from_bytes(read(jump+4*imm(0x44d72db), 4), 'little', signed=True) == 0x44d7343
assert ops[0x44d7763].op_str == 'r12' and ops[0x368ad71].op_str == 'rax, qword ptr [rsp + 0x360]'
assert disp(0x44d748f,1) == disp(0x368ad79,1) == disp(0x3686e68,1) == 88
for pc, dst in [(0x368b435,0x3686d90),(0x368b490,0x3686d90),(0x3686e72,0x36c7f70),(0x36c82e4,0x422e0f0)]:
    assert imm(pc)==dst
assert ops[0x422e25e].mnemonic == 'setb'
assert disp(0x44d73ac,1)==112
def lookup(x, final, case, mode):
    # Replay the stores in their original order before interpreting the lookup.
    buf=bytearray(i^0x9d for i in range(112))
    for pc, block in [(0x44d72b1,x[104:108]),(0x44d72ba,x[88:104]),
                      (0x44d72c4,x[108:124]),(0x44d72cd,x[124:]),
                      (0x44d72d1,x[:8]),(0x44d72d6,x[8:16]),
                      (0x44d72db,bytes([imm(0x44d72db)])),
                      (0x46e200f,final[16:]),(0x46e2013,final[:16]),
                      (0x46e2017,bytes([imm(0x46e2017)]))]:
        assert len(block)==ops[pc].operands[0].size
        buf[disp(pc):disp(pc)+len(block)]=block
    epoch=(1<<63)+17
    signer=bytes([3])*20
    world=m.member_world(122, ('ring','tree')[mode//2], 1, (('vec','tree')[mode%2],), (2,), 'first','first')
    world.update(epoch=epoch,signer=signer)
    small=bytes([4])*20 if case in (2,5) else signer
    big=signer[:-1]+bytes([2]) if case==2 else signer
    world['snaps'][0].update(epoch=17 if case==1 else epoch,
        entries=((bytes([0x35])*32,small),(bytes([0x85])*32,big)))
    before=oracle.start(world)
    oracle.put(m.OUT_AT,bytes(buf))
    oracle.machine.run(m.BY_ADDRESS,{m.RDI:m.OUT_AT,m.RSI:m.S_AT,m.RDX:m.SIGNER_AT,m.RCX:epoch})
    return oracle.finish(before,oracle.data(m.OUT_AT,112),None)

limit=imm(0x44d7270)
maximum=(1<<64)-1
counts=Counter()
for mode,suffix in enumerate((0x482133,0x482138,0x48213f,0x482146)):
    name=read(0x44e9b7,7)+read(suffix,7 if mode else 5)
    net=imm(0x4526ee1)^int(mode==imm(0x4526eda))
    address=bytes(range(mode,mode+20))
    for case in range(12):
        for bit in [-3,-2,-1,*range(0,1024,13)]:
            x=bytearray(range(128))
            if bit<0:
                x[:8]=(limit+bit+2).to_bytes(8,'little')
            else:
                x[bit//8]^=1<<(bit%8)
            amount=int.from_bytes(x[:8],'little')
            inputs.extend(x+bytes([mode,case,net])+name.ljust(16,b'\0')+address)
            status=count=0
            final=bytes(32)
            out=bytearray([165]*112)
            stored=bytes(104)
            def write(pc):
                out[:2]=imm(pc).to_bytes(2,'little')
            if amount>=limit:
                write(0x44d730e)
                out[8:16]=x[:8]
            else:
                abi=word(160)+x[88:108].rjust(32,b'\0')+x[108:].rjust(32,b'\0')+word(amount)+word(int.from_bytes(x[8:16],'little'))+word(17)+b'requestWithdrawal'.ljust(32,b'\0')
                chain=imm(0x4527052 if mode==imm(0x452704b) else 0x4527057)
                cid=k(bytes(12)+address+k(bytes(abi)))
                structure=k(k(schema)+k(lit(0x452704f,1))+cid)
                final=k(prefix+domains[chain][-1]+structure)
                count=10
                if case==3:
                    write(0x44d73d3)
                    out[8:16]=final[:8]
                elif case==4:
                    write(0x44d7482)
                else:
                    reply=lookup(x,final,case,mode)
                    if int.from_bytes(reply[:2],'little')!=imm(0x44d74be):
                        out=reply
                        assert out[33:41]==x[120:] and out[48:64]==x[:16]
                        assert out[2:8]==final[1:7] and out[16:33]==final[15:]
                    elif case==6:
                        write(0x44d77c0)
                    else:
                        write(0x44d776e)
                        if case==11:
                            status=3
                        else:
                            stored=reply[2:34]+x[16:88]
                            peer,votes={7:(1,2),8:(1,maximum+1),9:(0,maximum+1),10:(0,0)}.get(case,(1,3))
                            votes=min(votes,maximum)
                            total=peer+votes
                            left=total+total
                            right=imm(0x422e24d)*votes
                            borrow=(left&maximum)<(right&maximum)
                            status=1 if total<=maximum and (left>>64)<(right>>64)+borrow else 2
            counts[status,out[:2].hex()]+=1
            expected.extend(bytes([status,count])+final+out+stored)
print('outcomes',counts)
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got==expected,(len(got),len(expected),next((i for i,(x,y) in enumerate(zip(expected,got)) if x!=y),None))
    print('opt',level,'cases',len(inputs)//167,'bytes',len(got),hashlib.sha256(got).hexdigest())
