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
        if (0x44e96ca<=i.address<=0x44e9781 or 0x44d72db<=i.address<=0x44d73c1 or 0x4526e40<=i.address<=0x45270b6
                or 0x46e1cb0<=i.address<=0x46e1dea or 0x14cefbb<=i.address<=0x14cf0ba):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==start+len(body)
rel={int(l.split()[0],16):int(l.split()[-1],16) for l in
     subprocess.check_output(['readelf','-rW',target],text=True).splitlines()
     if 'R_X86_64_RELATIVE ' in l}
for pc,dst in [(0x44d72ed,0x4526e40),(0x4526e5a,0x4526230),(0x4526eec,0x154ad50),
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
v=json.loads((here.parent/'synthetic-vector.json').read_text())
assert v['target_sha256']==digest
inputs=bytearray()
expected=bytearray()
base=bytes.fromhex('08070605040302011817161514131211')+bytes(range(72))+bytes(range(40))+bytes(range(80,100))
def word(x):
    return x.to_bytes(32,'big')
def case(x,mode,show=False):
    inputs.extend(x+bytes([mode]))
    out=bytearray([165]*112)
    amount=int.from_bytes(x[:8],'little')
    if amount>=0xccccccccccccccc:
        out[:2]=bytes.fromhex('5401')
        out[8:16]=x[:8]
        expected.extend(bytes(32)+out)
        return
    abi=word(160)+x[88:108].rjust(32,b'\0')+x[108:128].rjust(32,b'\0')+word(amount)+word(int.from_bytes(x[8:16],'little'))+word(17)+b'requestWithdrawal'.ljust(32,b'\0')
    request=k(abi)
    if x==base:
        historical=k(abi[32:160]+abi[:32]+abi[160:])
        assert historical.hex()==v['keccak256'] and historical!=request
        print('negative offset-last',historical.hex())
    cid=k(bytes(12)+x[128:]+request)
    chain=imm(0x4527052 if mode==imm(0x452704b) else 0x4527057)
    domain=domains[chain]
    t=k(schema)
    a=k(lit(0x452704f,1))
    struct=k(t+a+cid)
    final=k(prefix+domain[-1]+struct)
    if show:
        print('mode',mode,'chain',chain,'request',request.hex(),'connection',cid.hex(),'struct',struct.hex(),'recovery',final.hex())
        assert k(prefix+domain[-1]+k(t+cid+a))!=final
        assert k(prefix+domain[-1]+k(t+k(b'b')+cid))!=final
    out[:2]=bytes.fromhex('7e00')
    out[8:16]=final[:8]
    expected.extend(b''.join([request,cid,*domain,t,a,struct,final,final,out]))
for mode in range(4):
    case(base,mode,True)
    for amount in (0,0xccccccccccccccb,0xccccccccccccccc,2**64-1):
        case(amount.to_bytes(8,'little')+base[8:],mode)
for bit in range(148*8):
    x=bytearray(base)
    x[bit//8]^=1<<(bit%8)
    case(bytes(x),bit%4)
for level in (0,3):
    got=subprocess.check_output([Path(sys.argv[1])/f'probe{level}'],input=inputs)
    assert got==expected,(len(got),len(expected),next((i for i,(x,y) in enumerate(zip(expected,got)) if x!=y),None))
    print('opt',level,'cases',len(inputs)//149,'bytes',len(got),hashlib.sha256(got).hexdigest())
    assert got[:464]==got[5*464-2*320:6*464-2*320] and got[:464]!=got[15*464-6*320:16*464-6*320]
    print('swapped words, alternate source and changed chain distinguished')
