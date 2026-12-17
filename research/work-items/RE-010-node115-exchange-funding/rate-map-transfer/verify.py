from hashlib import sha256
from pathlib import Path
import capstone
import json
import struct

w = Path("work/i3919/transfer")
elf = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(elf).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print("Capstone", capstone.__version__)
bounds = dict(tuple(int(v, 16) for v in line.split("pc=")[1].split(".."))
              for line in (w/"fde").read_text().splitlines())
slots = {}
for line in (w/"slots").read_text().splitlines():
    va, _, kind, dst = line.split()
    assert kind == "R_X86_64_RELATIVE"
    slots[int(va, 16)] = int(dst, 16)
assert slots == {0x642faf0:0x4402cd, 0x64df4a0:0x635de30, 0x64df770:0x1680bd0, 0x64e78a8:0x44770f0}

def code(a, b):
    return elf[a-4096:b-4096]

def show(a, b):
    for i in md.disasm(code(a,b), a):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    assert i.address+i.size == b

assert bounds[0x2bdf8f0] > 0x2bdfea4 and 0x44770f0 in bounds
for a,b in [(0x2bdfb9c,0x2bdfbb8),(0x2bdfca3,0x2bdfcb6),(0x2bdfda9,0x2bdfdc7),
            (0x2bdfe51,0x2bdfe5b),(0x2bdfe8b,0x2bdfea4),(0x2dc1526,0x2dc1546)]:
    show(a,b)

def rel(end):
    return end+struct.unpack("<i", code(end-4,end))[0]

start = rel(0x2bdfcb6)
assert start == 0x2dc13a0 and rel(0x2bdfea4) == 0x64e78a8
p = Path("research/work-items/RE-001-node115-foundation-map-float")
record, = (r for r in json.loads((p/"records.json").read_text())["records"] if r["start"] == start)
target = code(start,bounds[start])
offset = record["source_offset"]
source = bytes.fromhex((p/"rebuilt.hex").read_text())[offset:offset+len(target)]
assert bounds[start] == record["end"]
for label, body in [("source",source),("target",target)]:
    assert sha256(body).hexdigest() == record[label+"_body_sha256"]
    print(label, sha256(body).hexdigest())
print(record["symbol"], "raw", sum(a==b for a,b in zip(source,target)), len(target))
edges = {}
for r,b in zip(record["relocations"],record["bindings"],strict=True):
    pos = r["offset"]
    dst = b["destination"]
    assert r["addend"] == -4 and pos == b["offset"] and r["kind"] == b["kind"]
    if dst in bounds:
        assert bounds[dst]-dst == b["target_size"]
        assert sha256(code(dst,bounds[dst])).hexdigest() == b["target_hash"]
    else:
        assert dst in slots or dst in (0x63f0a50,0x5ee15f,0x642faf0)
    edges[pos] = dst
    print(pos,r["kind"],hex(dst),source[pos:pos+4].hex(),target[pos:pos+4].hex())

def place(destinations):
    out = bytearray(source)
    for pos,dst in destinations.items():
        struct.pack_into("<i",out,pos,dst-start-pos-4)
    return out

assert len(edges)==13 and place(edges)==target
for pos,dst in edges.items():
    assert place(edges | {pos:dst+1}) != target
for sibling in [0x2dbeb50,0x4dcf640]:
    assert struct.pack("<i",sibling-0x2bdfcb6)!=code(0x2bdfcb2,0x2bdfcb6)
print("conditional placement",len(target),"equal, 13 shifted destinations and 2 sibling calls rejected")
