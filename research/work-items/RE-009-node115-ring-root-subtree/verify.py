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
bounds = [(0x3917d20, 0x3917dad), (0x450e0e0, 0x450e12d), (0x450eb50, 0x450ed47), (0x41ae280, 0x41ae3db), (0x3916030, 0x3916036), (0x3916020, 0x3916026), (0x14199b0, 0x1419a59), (0x14196d0, 0x14198f8), (0x141a250, 0x141a8bf)]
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
rela = next(row for row in sections if row["name"] == ".rela.dyn")
relocs = {va: (info, addend) for va, info, addend in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]])}
for slot, target in [(0x648e2f8,0x3916030),(0x648e300,0x3916020),(0x6479f38,0x14199b0),(0x6479f40,0x14196d0),(0x64df530,0x14199b0),(0x64df550,0x14196d0)]:
    assert relocs[slot] == (8, target)
print("six descriptor and thunk relocations matched")
