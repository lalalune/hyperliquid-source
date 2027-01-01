"""Compare ring collection with isolated optimized Rust."""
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
import json
def extent(start):
    f, = (f for f in fdes if f["start"]==start)
    offset = text["offset"]+start-text["address"]
    b = data[offset:offset+f["end"]-start]
    print("FDE",hex(start),hex(f["end"]),hex(offset),hashlib.sha256(b).hexdigest())
    return b

t = Path(sys.argv[1])
sha = lambda b: hashlib.sha256(b).hexdigest()
caller = extent(0x3884ae0)
assert caller[44:49] == bytes.fromhex("e8bf0e5400")
start = 0x3dc59d0
target_body = extent(start)
assert sha(target_body) == "ffdbc4b2eb0fcc5d8e2ba07c7faf9138f70ec634f972654f76f1ed41d38cdb00"
for i in md.disasm(target_body,start):
    print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")

def compiled(path):
    global data, text, fdes
    data = path.read_bytes()
    sec = sections(data)
    text = next(s for s in sec if s["name"] == ".text")
    _, fdes = eh_frame_records(data, sec)
    sym, = [l.split() for l in subprocess.check_output(["nm","-S",path],text=True).splitlines()
            if l.endswith(" T collect_rows")]
    body = extent(int(sym[0],16))
    assert len(body) == int(sym[1],16)
    return body

body = compiled(t/"1.so")
assert body == compiled(t/"2.so")
print("compiler",body.hex())
assert body != target_body
print(json.dumps(dict(target=digest,kind="rust-alloc",label="collect_rows",va=hex(start),size=len(target_body),compiler_size=len(body),raw_equal=False,source_sha256=sha((here/"collect.rs").read_bytes()),compiler_sha256=sha(body)), sort_keys=True))
for label, lo, hi in [("first",0xc0,0x154),("wrapped",0x175,0x3a7)]:
    b = body[lo:hi]
    assert b == target_body[lo:hi]
    assert sum(i.size for i in md.disasm(b,start+lo)) == hi-lo
    assert bytes([b[0]^1])+b[1:] != target_body[lo:hi]
    print(json.dumps(dict(target=digest,kind="rust-alloc",label=label,va=hex(start+lo),
        offset=lo,size=len(b),raw_equal=True,source_sha256=sha((here/"collect.rs").read_bytes()),
        compiler_hex=b.hex(),changed_opcode_equal=False), sort_keys=True))
n = wrapped = total = 0
expected = hashlib.sha256()
for cap in [0,1,7,21,63,64,65,79]:
    slots = [bytes((73*j+19*i)%256 for i in range(104)) for j in range(cap)]
    for head in range(max(1,cap)):
        for length in range(cap+1):
            first = min(cap-head,length)
            expected.update(b"".join(slots[head:head+first]+slots[:length-first]))
            total += length*104
            wrapped += length>first
            n += 1
actual = subprocess.check_output([t/"probe"])
assert len(actual)==total and sha(actual)==expected.hexdigest()
print("cases",n,"wrapped",wrapped,"bytes",total,sha(actual))
