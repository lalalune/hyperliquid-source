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
bounds = [(0x38c2a40, 0x38c2df9), (0x434d2c0, 0x434d930), (0x3c28a90, 0x3c28d79), (0x3c29210, 0x3c2936f), (0x3d9e820, 0x3d9e9b6), (0x43d7720, 0x43d79b0)]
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
sections_by_name = {row["name"]: row for row in sections}
def section_bytes(name):
    row = sections_by_name[name]
    return data[row["offset"]:row["offset"] + row["size"]]
slot = 0x3c28b2e + 0x28b6eca
info = next(info for va, info, _ in struct.iter_unpack("<QQq", section_bytes(".rela.dyn")) if va == slot)
assert info & 0xffffffff == 6
offset = struct.unpack_from("<I", section_bytes(".dynsym"), 24 * (info >> 32))[0]
assert section_bytes(".dynstr")[offset:].split(b"\0", 1)[0] == b"bcmp"
print("ELF comparator: bcmp")
