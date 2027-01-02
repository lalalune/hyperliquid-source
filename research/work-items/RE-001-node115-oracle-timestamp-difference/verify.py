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
bounds = [(0x162a290, 0x162a42b), (0x366f900, 0x366fbe4)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
def matches(values):
    return set(values) == set(expected) and all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
for key in tuple(expected)[::max(1,len(expected)//6)]:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")

import struct
rela = next(s for s in sections if s["name"] == ".rela.dyn")
rows = struct.iter_unpack("<QQq",data[rela["offset"]:rela["offset"]+rela["size"]])
slot = 0x366fb47 + 6 + 0x2e71473
assert slot == 0x64e0fc0
assert [(kind,target) for va,kind,target in rows if va == slot] == [(8,0x162a290)]
table = 0x162a2e7 - 0x11be63d
assert table == 0x46bcaa
leaps = 0
for year, actual in enumerate(read_va(data,table,400)):
    assert actual == leaps
    leaps += year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
assert leaps == 97
assert struct.unpack("<d",read_va(data,0x458d50,8))[0] == 1e9
assert struct.unpack("<d",read_va(data,0x459010,8))[0] == float("inf")
print("400 Gregorian carry bytes and the oracle call relocation matched")
