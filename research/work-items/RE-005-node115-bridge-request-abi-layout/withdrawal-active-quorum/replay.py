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

for start, ranges in [
    (0x368acd0,[(0x368ad71,0x368ad85),(0x368add0,0x368ade6),(0x368aee0,0x368aef0),
                (0x368afb0,0x368b02d),(0x368b41c,0x368b4c5)]),
    (0x3686d90,[(0x3686d90,0x3686fba)]),
    (0x451e6e0,[(0x451e720,0x451e74c)]),
    (0x3daacf0,[(0x3daad35,0x3daad6e)]),
    (0x36c7f70,[(0x36c8027,0x36c80bb),(0x36c8159,0x36c8171),(0x36c82d0,0x36c82e9)]),
    (0x4351520,[(0x4351520,0x43516c2)]),
    (0x422e0f0,[(0x422e0f0,0x422e273)])]:
    body = extent(start)
    ins = list(md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    for i in ins:
        ops[i.address] = i
        if any(lo <= i.address < hi for lo, hi in ranges):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

edges = {
    0x368b435:0x3686d90, 0x368b490:0x3686d90, 0x368b478:0x3cddd50,
    0x3686e63:0x451e6e0, 0x451e72a:0x3daacf0, 0x3686e72:0x36c7f70,
    0x36c8159:0x3bcb550, 0x36c82e4:0x422e0f0, 0x422e100:0x4351520,
}
assert all(ops[v].mnemonic=="call" and ops[v].operands[0].imm==t for v,t in edges.items())
assert ops[0x368ad79].operands[1].mem.disp == ops[0x3686e68].operands[1].mem.disp == 88
assert ops[0x3686f9d].mnemonic == "ud2"
assert ops[0x3686f72].operands[0].imm == 0x3686f9d
assert ops[0x36c80a3].operands[1].imm == 155
for va, kind in [(0x435156d,"jb"),(0x435165d,"jne"),(0x422e167,"jb"),
                 (0x422e224,"jb"),(0x422e241,"jne"),(0x422e25e,"setb")]:
    i = ops[va]
    assert i.mnemonic == kind
    b = bytearray(i.bytes)
    b[int(b[0] == 15)] ^= 1
    assert next(md.disasm(bytes(b),va)).mnemonic != kind
    print("rejected",hex(va),b.hex())

from itertools import product
from struct import pack

limit = (1<<64)-1
def predicate(mask, weights):
    signed = sum(w for i,w in enumerate(weights) if mask >> i & 1)
    total = sum(weights)
    if max(signed,total)>limit:
        return False
    # Reconstruct the borrow of the low limb, then the high limb.
    left = total+total
    right = ops[0x422e24d].operands[1].imm*signed
    borrow = (left&limit)<(right&limit)
    return (left>>64)<(right>>64)+borrow

data_in, expected = bytearray(), bytearray()
crossings = 0
for mode,mask,key,n,weights in product(range(8),range(16),range(4),(0,63),[
    (0,0,0),(2,1,0),(3,1,0),(1,1,1),(1,2,3),(limit,0,0),
    (limit-1,2,0),(limit//3*2,limit//3,0),(limit//3*2+1,limit//3-1,0),
    (1<<63,1<<63,1),(1<<63,1,1)]):
    data_in.extend(pack("<4B3Q",mode,mask,key,n,*weights))
    hit = not (mode&1) and key<3
    new = mask | (hit<<key)
    before,after = predicate(mask,weights),predicate(new,weights)
    crossed = hit and not mode&4 and not before and after
    crossings += crossed
    expected.extend([before,after,hit+crossed,bool(mode&4 or crossed),new.bit_count()+n,
                     3 if hit else 255 if mask>>key&1 else 0])
for level in (0,3):
    result = subprocess.check_output([Path(sys.argv[1])/f"probe{level}"],input=data_in)
    assert result == expected
    print("opt",level,"cases",len(expected)//6,"crossings",crossings,
          "bytes",len(result),"sha256",hashlib.sha256(result).hexdigest())
