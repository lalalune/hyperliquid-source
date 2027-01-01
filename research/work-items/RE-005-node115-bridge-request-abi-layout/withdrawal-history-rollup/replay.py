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

import json
from itertools import product
from struct import pack
root = Path(sys.argv[1])
for va, ranges in [
    (0x368acd0,[(0x368ad71,0x368ad85),(0x368afb0,0x368afdb),(0x368b42a,0x368b43a)]),
    (0x3686d90,[(0x3686e68,0x3686e77)]),
    (0x36c7f70,[(0x36c8027,0x36c8060),(0x36c8151,0x36c8168)]),
    (0x3bcb550,[(0x3bcb586,0x3bcb59f)]),
    (0x3dd9480,[(0x3dd94cb,0x3dd9515),(0x3dd9570,0x3dd95fd),
                (0x3dd96aa,0x3dd96c5),(0x3dd9789,0x3dd97b0),(0x3dd9880,0x3dd98c4)]),
    (0x37c4430,[(0x37c4430,0x37c446e),(0x37c45f1,0x37c4614)]),
    (0x4351de0,[(0x4351de0,0x4351f56)])]:
    target_body=extent(va)
    ins=list(md.disasm(target_body,va))
    assert sum(i.size for i in ins)==len(target_body)
    for i in ins:
        ops[i.address]=i
        if any(a<=i.address<b for a,b in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")

for addr,dest in [(0x368afc0,0x4551810),(0x36c8032,0x4551810),(0x368b435,0x3686d90),
                  (0x3686e72,0x36c7f70),(0x36c8159,0x3bcb550),(0x3bcb590,0x3dd9480),
                  (0x3dd95e1,va),(0x3dd9897,va),(0x4351f13,0x37c4430)]:
    assert ops[addr].mnemonic=="call" and ops[addr].operands[0].imm==dest
for addr in (0x4351e47,0x4351e4b,0x4351f28,0x4351f2c):
    assert ops[addr].mnemonic=="cmovb"
    bad=bytearray(ops[addr].bytes)
    bad[-2]^=1
    assert next(md.disasm(bytes(bad),addr)).mnemonic=="cmovae"
    print("reject",hex(addr),bad.hex())
assert ops[0x4351e40].operands[1].mem.disp==24
assert ops[0x4351e60].operands[1].mem.disp==32
assert ops[0x3dd96c1].operands[0].mem.disp==32

limit=(1<<64)-1
cases,expected=bytearray(),bytearray()
wraps=saturated=0
for mode,n,key,weights in product(range(6),(0,1,2,3,4,11,12,64,127,255),range(3),
        [(0,0,0,0),(2,0,0,1),(1,2,3,4),(limit,1,0,0),(limit,1,0,1),
         (1<<63,1<<63,1,0),(limit//3,limit//3,1,limit//3)]):
    for shift in sorted({0,n//2,max(0,n-1)} if mode%2==0 else {0}):
        wraps+=shift>0
        cases.extend(pack("<4B4Q",mode,n,shift,key,*weights))
        raw=sum(weights[i%3] for i in range(n))
        saturated+=raw>limit
        pair=[min(raw,limit),weights[3]]
        hit=mode<2 and key<2
        chosen=hit and sum(pair)<=limit and pair[key]*3>sum(pair)*2
        expected.extend(pack("<Q3B",pair[0],hit+chosen,chosen,hit))
for label in ("probe0","probe3","linked1","linked2"):
    result=subprocess.check_output([root/label],input=cases)
    assert result==expected
    print(label,len(cases)//36,"wraps",wraps,"saturated",saturated,"bytes",len(result),hashlib.sha256(result).hexdigest())

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def compiled(path):
    elf=path.read_bytes()
    section, = [s for s in sections(elf) if s["name"]==".text"]
    symbols=subprocess.check_output(["nm","-S",path],text=True).splitlines()
    def locate(name):
        line, = [line for line in symbols if name in line and "stake" in line]
        start,length=(int(x,16) for x in line.split()[:2])
        return start,length
    start,length=locate("withdrawal_stake")
    off=start-section["address"]+section["offset"]
    body=elf[off:off+length]
    decoded=list(md.disasm(body,start))
    assert sum(i.size for i in decoded)==length and decoded[-1].mnemonic=="ret"
    call, = [i for i in decoded if i.mnemonic=="call"]
    assert call.operands[0].imm==locate("next_tree")[0]
    print(path.name,hex(start),length,"tree call",hex(call.address),call.op_str)
    return body

body=compiled(root/"linked1")
assert body==compiled(root/"linked2")
source=Path("src/node115-bridge-request-abi/src/stake.rs")
base=dict(label="withdrawal_stake",target_sha256=digest,va=hex(va),
          dependency=None,source=str(source),source_sha256=sha(source.read_bytes()),
          compiler_offset=0,target_offset=0)
print(json.dumps(dict(base,size=len(target_body),compiler_size=len(body),
      target_body_sha256=sha(target_body),compiler_sha256=sha(body),
      raw_equal=body==target_body,compiler_hex=body.hex()), sort_keys=True))
assert len(target_body)==374
assert len(body)!=len(target_body)
length=0x4351e23-va
assert body[:length]==target_body[:length]
assert next(md.disasm(body[length:],va+length)).mnemonic=="jne"
corrupt=bytearray(body[:length])
corrupt[-1]^=1
assert corrupt!=target_body[:length]
print(json.dumps(dict(base,label="withdrawal_stake iterator dispatch prefix",
      size=length,compiler_size=length,raw_equal=True,compiler_hex=body[:length].hex(),
      compiler_sha256=sha(body[:length]),corruption_rejected=True), sort_keys=True))
