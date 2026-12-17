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
bounds = [(0x54a9c70, 0x54b66a2), (0x54b66b0, 0x54c2ae8), (0x5b32a10, 0x5b32e13), (0x5b32600, 0x5b32a03), (0x24e5d00, 0x24e5f87), (0x4dc3d30, 0x4dc42ee), (0x4da7a60, 0x4da7b7c), (0x4dd9ad0, 0x4dd9bca), (0x2bdf8f0, 0x2beafa1), (0x44d8590, 0x44d8a0f)]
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
rela = next(s for s in sections if s["name"] == ".rela.dyn")
rel = {va:(kind,target) for va,kind,target in struct.iter_unpack("<QQq",data[rela["offset"]:rela["offset"]+rela["size"]])}
assert rel[0x64e7898] == (8,0x44d8590)
assert rel[0x24e5e57 + 6 + 0x4000113] == (8,0x44d9060)
slot = 0x54aad90 + 6 + 0x103b3b2
assert slot == 0x54b77b0 + 6 + 0x102e992 and rel[slot][0] == 8
print("premium, rate and growth slots matched")
