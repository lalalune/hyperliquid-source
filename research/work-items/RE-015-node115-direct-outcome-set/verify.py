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

def _strict_object_pairs_269_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

data = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in header}
extents = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
md = Cs(CS_ARCH_X86, CS_MODE_64)
actual = {}
bounds = [(0x2271480, 0x2271757), (0x41a5a00, 0x41a5cd7), (0x52fc050, 0x52fc327), (0x28ffab0, 0x28ffcc6), (0x44b81c0, 0x44b83d6), (0x50c0580, 0x50c085e), (0x22e6fc0, 0x22e705c), (0x3675b90, 0x3675c2c), (0x2276c90, 0x2276d98), (0x419e5f0, 0x419e6f8), (0x52f3ba0, 0x52f3d6f), (0x22997f0, 0x22999d9), (0x41d3f60, 0x41d4149), (0x5324f50, 0x5325139), (0x25e7940, 0x25e7c09), (0x25eab50, 0x25eab9e), (0x3d50270, 0x3d50539), (0x57ceba0, 0x57cee7f)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_269_0204)
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
for key in tuple(expected)[::max(1,len(expected)//6)]:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")

import re

for start in (0x28ffab0, 0x44b81c0, 0x50c0580):
    end = dict(bounds)[start]
    instructions = list(md.disasm(read_va(data, start, end-start), start))
    keys = []
    for here, following in zip(instructions, instructions[1:]):
        disp = re.fullmatch(r"rsi, \[rip - (0x[0-9a-f]+)\]", here.op_str)
        if here.mnemonic == "lea" and disp and following.mnemonic == "mov" and following.op_str.startswith("edx, "):
            va = here.address + here.size - int(disp.group(1), 16)
            size = int(following.op_str.split(", ")[1], 0)
            keys.append(read_va(data, va, size))
    assert keys == [b"outcome", b"settleFraction", b"details", b"nameAndDescription", b"sideNames"]
print("fifteen ELF field labels matched")
