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
bounds = [(0x22e0850, 0x22e0b29), (0x25a0a10, 0x25a0c4a), (0x5d0e4c0, 0x5d0e871)]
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

def relative(site, opcode):
    item = read_va(data, site, len(opcode) + 4)
    assert item.startswith(opcode)
    return site + len(item) + struct.unpack_from("<i", item, len(opcode))[0]

rela = next(s for s in sections if s["name"] == ".rela.dyn")
entries = struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]])
bindings = {slot: dest for slot, kind, dest in entries if kind == 8}
for site in (0x25a0b29, 0x25a0bd3):
    slot = relative(site, bytes.fromhex("ff15"))
    assert bindings[slot] == 0x5d0e4c0
    assert bindings.get(slot + 1) != 0x5d0e4c0
base = relative(0x5d0e4fd, bytes.fromhex("4c8d35"))
assert base == 0x950b00
# The emitter indexes eight-byte entries by exp + 324 and advances its
# output pointer by the u16 at offset six. Check the entire table.
for exponent in range(-324, 309):
    actual = read_va(data, base + 0x870 + 8 * (exponent + 324), 8)
    expected = f"e{exponent:+d}".encode("ascii")
    assert actual == expected.ljust(6, bytes(1)) + len(expected).to_bytes(2, "little")
window = read_va(data, 0x5d0e647, 10)
assert window == bytes.fromhex("418d44240583f8157338")
assert [e for e in range(-324, 309) if (e + window[4]) % 2**32 < window[7]] == list(range(-5, 16))
print("2 relocated float calls, fixed window -5..15, and 633 signed exponent records verified")
