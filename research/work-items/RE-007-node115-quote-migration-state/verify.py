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
bounds = [(0x2c47660, 0x2c4d2e9), (0x2c44c50, 0x2c46074), (0x55a72e0, 0x55a8816), (0x55a8820, 0x55a9d56), (0x419e240, 0x419e5e7), (0x4481380, 0x4481b3a), (0x44f6f40, 0x44f76ba), (0x449dbc0, 0x449dfd9)]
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

def arm(base, tag):
    return base + int.from_bytes(read_va(data,base + 4*tag,4),"little",signed=True)
assert arm(0x60a800,16) == 0x2c48309
assert arm(0x60a848,16) == 0x2c4892d
assert arm(0x449dd9a-0x3cce6b6,3) == 0x449de16
assert read_va(data,0x449de1d-0x3ccd20d,1) == b"m"
assert read_va(data,0x449de43-0x3ccd233,1) == b"m"
assert read_va(data,0x449dd7a-0x3ccb432,14) == b"disabled_state"
print("migration dispatch and both distinct m fields matched")
