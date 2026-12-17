"""Authenticate the selected node #115 instructions offline. Run from the repository root."""
import hashlib
import json
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
sys.path.insert(0, "tools")
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in header}
extents = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
md = Cs(CS_ARCH_X86, CS_MODE_64)
actual = {}
bounds = [(0x38c2690, 0x38c2a3e), (0x433c700, 0x433c823), (0x3d47ec0, 0x3d48019), (0x3d48830, 0x3d48969), (0x3d5e960, 0x3d5eb99), (0x5d34e40, 0x5d35009), (0x5d35050, 0x5d3506e), (0x3d484f0, 0x3d48679), (0x31a0a10, 0x31a1269), (0x3efa220, 0x3efa2cb), (0x3916520, 0x3916862)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
for key in tuple(expected)[::max(1,len(expected)//6)]:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")

import struct
table = 0x31a0a9b - 0x2ad908f
for marker, target in [(0xc4,0x31a0cfd),(0xc5,0x31a0c48),(0xc6,0x31a0c29)]:
    assert table + int.from_bytes(read_va(data,table+marker*4,4),"little",signed=True) == target
rela = next(s for s in sections if s["name"] == ".rela.dyn")
rel = {va: (info,target) for va,info,target in struct.iter_unpack("<QQq",data[rela["offset"]:rela["offset"]+rela["size"]])}
for slot,target in [(0x64e61a0,0x5d34c90),(0x64e6f60,0x5d34e40),(0x64e61b0,0x5d35050),(0x64e6d88,0x5bde030)]:
    assert rel[slot] == (8,target)
prefix_slot = 0x6479df0 + 27*8
assert rel[prefix_slot][0] == 8 and read_va(data,rel[prefix_slot][1],2) == b"Ec"
print("bin marker targets and pinned-read relocations matched")
