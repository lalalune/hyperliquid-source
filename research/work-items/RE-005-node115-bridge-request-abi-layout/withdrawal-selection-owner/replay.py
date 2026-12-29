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
def run(*args):
    return subprocess.check_output(args,text=True)
def sha(b):
    return hashlib.sha256(b).hexdigest()

for va,ranges in [
    (0x368acd0,[(0x368ad04,0x368ad20),(0x368b41c,0x368b4d5),(0x368b541,0x368b5c7),
                (0x368b5eb,0x368b601),(0x368b6ac,0x368b78e),(0x368b7e5,0x368b7f7),(0x368b8fc,0x368b95d)]),
    (0x4586c60,[(0x4586c71,0x4586d22),(0x4586e6c,0x4586e75),(0x4586f45,0x4586f79)]),
    (0x45082c0,[(0x4508303,0x450834d),(0x450839f,0x45083de),(0x450849f,0x45084c7)]),
    (0x4584da0,[(0x4584dae,0x4584dcb)]),
    (0x44d7210,[(0x44d7765,0x44d77aa),(0x44d77ca,0x44d7810)])]:
    body=extent(va)
    if va==0x4586c60:
        target_body=body
    for i in md.disasm(body,va):
        ops[i.address]=i
        if any(a<=i.address<b for a,b in ranges):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    assert i.address+i.size==va+len(body)
for site,to in [(0x368b549,0x4586c60),(0x4586f52,0x45082c0),(0x368b5f7,0x4584da0),
                (0x368b47f,0x368ade1),(0x368b497,0x368ade1),(0x44d7765,0x368acd0)]:
    assert ops[site].operands[0].imm==to
stride=ops[0x4586c75].operands[-1].imm
assert stride==ops[0x4508303].operands[-1].imm==ops[0x44d779c].operands[-1].imm==104
assert ops[0x368b77f].operands[0].mem.disp==72
assert ops[0x368b784].operands[0].mem.disp==56
assert ops[0x368b90c].operands[0].mem.disp==80
for k in (1,2):
    obj=(root/f'owner{k}.o').read_bytes()
    section,=[s for s in sections(obj) if s['name'].startswith('.text.') and 'copy_primary' in s['name']]
    code=obj[section['offset']:section['offset']+section['size']]
    if k==1:
        first=code
    assert first==code
    print('copy_primary',k,len(code),sha(code),'target',len(target_body),sha(target_body))
assert len(code)!=len(target_body)
print('extent mismatch, no alignment or masks')
if '--record' in sys.argv:
    (here/'compiler.hex').write_text(code.hex()+'\n', encoding="utf-8")
assert bytes.fromhex((here/'compiler.hex').read_text(encoding="utf-8"))==code
record=dict(target_sha256=digest,va='0x4586c60',label='copy_primary',dependency='rust-alloc',
            target_size=len(target_body),target_body_sha256=sha(target_body),source_offset=0,
            source_size=len(code),source_sha256=sha(code),raw_result='extent-mismatch')
if '--record' in sys.argv:
    (here/'records.json').write_text(json.dumps([record],indent=2)+'\n', encoding="utf-8")
assert json.loads((here/'records.json').read_text(encoding="utf-8"))==[record]

for level in [0,3]:
    output=subprocess.check_output([root/f'probe{level}'])
    pos=count=0
    for tree in [False,True]:
        for n in range(66):
            for head in ([0] if tree else [0,1,n//2,n+1]):
                for at in range(n+1):
                    rows=[bytes([2*i+1])*32+pack('<Q',0x1234567800000000+i)*9 for i in range(n)]
                    rows.insert(at,bytes([2*at])*32+bytes(i^n for i in range(stride-32)))
                    key=pack('<Q',2**64-3)+bytes([at])*20
                    expected=key+b''.join(rows)+bytes([n>=(32 if tree else 64)])
                    actual=output[pos:pos+len(expected)]
                    assert actual==expected,(n,head,at,tree)
                    if at==0:
                        for j in [0,28,28+stride-1,len(expected)-1]:
                            bad=bytearray(actual)
                            bad[j]^=1
                            assert bad!=expected
                    pos+=len(expected)
                    count+=1
    assert pos==len(output)
    print('opt',level,'cases',count,'bytes',pos,sha(output),'key, signer, tail and representation corruptions rejected')
