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
bounds = [(0x472e8c0, 0x472ea1e), (0x472e750, 0x472e8b9), (0x1620be0, 0x1621728)]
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
table = 0x46b204
handlers = {6: 0x1620fb0, 7: 0x1620f7a, 14: 0x1620e7a, 16: 0x1620e6e, 17: 0x1620f86}
for kind, handler in handlers.items():
    assert table + struct.unpack("<i", read_va(data, table + 4*kind, 4))[0] == handler
for site, target in [(0x472e817, 0x6405668), (0x472e81e, 0x6405818),
                     (0x472e985, 0x6405668), (0x472e98c, 0x6405818)]:
    assert site + 7 + struct.unpack("<i", read_va(data, site+3, 4))[0] == target
print("Both adapters select the same item array; five civil kinds use the width-two scanner.")
