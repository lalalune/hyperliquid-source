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
bounds = [(0x17023b0, 0x17024d7), (0x173ea10, 0x173eb1d), (0x173edc0, 0x173f53f), (0x173d560, 0x173d824)]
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

from freeze_snapshot_115 import relative_relocations
relocs=relative_relocations(data)
esc_slot=0x173d59a+0x4da3e3e
hex_slot=0x173d5a1+0x4da3e3f
assert esc_slot==0x64e13d8 and hex_slot==0x64e13e0
esc=bytearray(256)
esc[:32]=b"u"*32
for i,b in [(8,98),(9,116),(10,110),(12,102),(13,114),(34,34),(92,92)]: esc[i]=b
assert read_va(data,relocs[esc_slot],256)==esc
assert read_va(data,relocs[hex_slot],16)==b"0123456789abcdef"
print("native escape classifications and hex alphabet matched")
