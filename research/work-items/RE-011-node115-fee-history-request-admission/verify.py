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
bounds = [(0x2d0bee0, 0x2d0d282), (0x1e52610, 0x1e5327f), (0x26e9e00, 0x26e9ec5), (0x29ffb40, 0x2a000f4), (0x29fe020, 0x29fe09c), (0x29fd480, 0x29fd604), (0x29fd990, 0x29fdb57), (0x22a64b0, 0x22a660e), (0x2a1fd20, 0x2a21c6d), (0x1705060, 0x170517c), (0x5bdbf30, 0x5bdcfbf), (0x5bd7df0, 0x5bd84d3)]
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
relocs = {slot: target for slot, kind, target in struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}

def relative(site, prefix):
    opcode = bytes.fromhex(prefix)
    raw = read_va(data, site, len(opcode) + 4)
    assert raw.startswith(opcode)
    return site + len(raw) + struct.unpack_from("<i", raw, len(opcode))[0]

def arm(table, tag):
    return table + struct.unpack("<i", read_va(data, table + tag * 4, 4))[0]

assert read_va(data, relative(0x2d0c1e0, "488d15"), 14) == b"Invalid params"
assert relocs[relative(0x26e9e42, "ff15")] == 0x143e0e0
assert relocs[relative(0x2a2093b, "ff15")] == 0x1705060
assert arm(relative(0x1705082, "488d05"), 0) == 0x1705092
assert relocs[relative(0x17050cf, "ff15")] == 0x5bdbf30
assert relocs[relative(0x5bdbf9c, "ff15")] == 0x5bd7df0
code_table = relative(0x5bdbf4a, "488d0d")
text_table = relative(0x5bd7df7, "488d0d")
for tag, target, message, site in [
    (9, 0x5bd8020, b"invalid block range", 0x5bd802b),
    (23, 0x5bd7fe6, b"invalid reward percentiles", 0x5bd7ff1),
]:
    assert arm(code_table, tag) == 0x5bdbf5a
    assert arm(text_table, tag) == target
    assert read_va(data, relative(site, "488d35"), len(message)) == message
assert arm(text_table, 9) != arm(text_table, 23)
print("both native semantic error tags reach code -32602 and their distinct wire messages")
