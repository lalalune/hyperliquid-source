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
bounds = [(0x44eb7a0, 0x44eb977), (0x4513570, 0x45135e6), (0x45131f0, 0x4513265), (0x45133f0, 0x4513464), (0x4305d40, 0x4305da5), (0x37b9710, 0x37b979d), (0x37166a0, 0x3716705), (0x41d6980, 0x41d698c), (0x41ad060, 0x41ad066), (0x43025f0, 0x43025f6), (0x4302e50, 0x4302e56), (0x41f8050, 0x41f8056), (0x4303b70, 0x4303b76), (0x4303710, 0x4303716), (0x45127d0, 0x451281d), (0x4512d20, 0x4512d6d), (0x4512780, 0x45127cd), (0x4305cf0, 0x4305d3d), (0x364cf50, 0x364cfa1), (0x3d66de0, 0x3d66e2d), (0x35c3f40, 0x35c3f8d), (0x141a020, 0x141a248), (0x14196d0, 0x14198f8), (0x141ba80, 0x141bb34), (0x14199b0, 0x1419a59), (0x141b9b0, 0x141ba72), (0x3d69080, 0x3d69212), (0x41ae280, 0x41ae3db), (0x41adc70, 0x41ade81), (0x141a250, 0x141a8bf)]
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
section = next(s for s in sections if s["name"] == ".rela.dyn")
rel = {va: (info,target) for va,info,target in struct.iter_unpack("<QQq",data[section["offset"]:section["offset"]+section["size"]])}
expected_slots = {
    0x648d370:0x4513570, 0x648d378:0x45127d0, 0x648d3e8:0x45131f0, 0x648d3f0:0x4512d20, 0x648d410:0x45133f0, 0x648d418:0x4512780,
    0x648e868:0x4305d40, 0x648e870:0x4305cf0, 0x648e750:0x4302e50, 0x648e758:0x43025f0, 0x648e7f0:0x37b9710, 0x648e7f8:0x364cf50,
    0x64828e0:0x14199b0, 0x64828e8:0x14196d0, 0x6484b40:0x41d6980, 0x6484b48:0x41ad060,
    0x646a0d8:0x41f8050, 0x646a0e0:0x43025f0, 0x646a218:0x4303b70, 0x646a220:0x4303710, 0x646a3e8:0x3d69080, 0x646a3f0:0x3d66de0,
    0x647a2a8:0x37166a0, 0x647a2b0:0x35c3f40, 0x648e5d8:0x459280, 0x648e5e0:0x648e1f0, 0x648e5e8:0x459348, 0x648e5f0:0x648e1f0,
    0x648e208:0x14199b0, 0x648e210:0x14196d0, 0x6479f38:0x14199b0, 0x6479f40:0x14196d0, 0x64df4f8:0x141a020,0x64df5d8:0x141ba80,0x64df600:0x141b9b0,0x64df530:0x14199b0,
}
assert all(rel[slot] == (8,target) for slot,target in expected_slots.items())
assert read_va(data,0x459280,8) == (1).to_bytes(8,"little")
assert read_va(data,0x459348,8) == bytes(8)
print("constructor, writer and presence-constant relocations matched")
