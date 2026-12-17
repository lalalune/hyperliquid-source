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
 (0x368acd0,[(0x368ad0e,0x368ad6c),(0x368ae04,0x368ae28),(0x368ae5e,0x368ae7e),(0x368b1d1,0x368b26a),(0x368b323,0x368b435),(0x368b478,0x368b4c5)]),
 (0x43523d0,[(0x43523eb,0x43523f7),(0x4352490,0x43524cb),(0x435258a,0x43525ed),(0x435262a,0x43526e0),(0x4352710,0x435272d),(0x4352780,0x43527c2),(0x43527e0,0x4352834)]),
 (0x3f185e0,[(0x3f185f6,0x3f18687)]),
 (0x3f16a70,[(0x3f16a86,0x3f16be3)]),
 (0x3686d90,[(0x3686e83,0x3686ea3),(0x3686f4d,0x3686f9f)])]:
    body=extent(va)
    ins=list(md.disasm(body,va))
    assert sum(i.size for i in ins)==len(body)
    for i in ins:
        ops[i.address]=i
        if any(a<=i.address<b for a,b in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or "-")
for a,b in [(0x368b33c,0x43523d0),(0x368b38c,0x3f185e0),(0x368b417,0x3f16a70),
            (0x43525d6,0x45521d0),(0x4352716,0x45521d0),(0x43526b5,0x35bd940),
            (0x43527ae,0x35bd940),(0x3f16ba7,0x45467c0),(0x3f16b1d,0x37079a0)]:
    assert ops[a].mnemonic=='call' and ops[a].operands[0].imm==b
for a,op in [(0x368b347,'ja'),(0x368b264,'je'),(0x4352692,'je'),(0x43525de,'sete'),(0x43527f7,'cmovb')]:
    i=ops[a]
    assert i.mnemonic==op
    bad=bytearray(i.bytes)
    bad[1 if bad[0]==15 else 2 if bad[0]==72 else 0]^=1
    assert next(md.disasm(bytes(bad),a)).mnemonic!=op
    print('reject',hex(a),bad.hex())
limit=ops[0x368b341].operands[1].imm
assert limit==2199
assert [ops[a].operands[1].imm for a in (0x3f16aa1,0x3f16aa9,0x3f16aba,0x3f16ac3)]==[0,8,0,8]
expected=''
for n,m in product([0,2198,2199,2200,2201],range(7)):
    rows=[(i%3,i,7) for i in range(n+3)]+([(99,91,8)] if m else [])
    count=sum(k!=outer and voter==7 for outer,k,voter in rows)
    hit=m in (2,3)
    selected=91 if m==4 else 90 if m==3 else 0
    shape=int(hit)
    if m==6: result='None'
    elif m==5: result='Some(Pair(SignerMissing))'
    elif m==4: result='Some(Pair(Conflict))'
    elif not hit and count>limit: result='Some(LimitReached)'
    else:
        result='Some(Pair(Updated))' if selected else 'Some(Pair(Selected))'
        selected,shape=90,2
    groups=3+int(m!=0 or shape==2)
    expected+=f'{n} {m} {count} {result} {groups} {selected} {shape} {count}\n'
print(expected,end='')
for level in [0,3]:
    actual=subprocess.check_output([root/f'probe{level}'])
    assert actual==expected.encode()
    print(level,len(actual),hashlib.sha256(actual).hexdigest(),'35 matched')
