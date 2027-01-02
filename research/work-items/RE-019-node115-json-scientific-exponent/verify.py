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
bounds = [(0x3ef20f0, 0x3ef2432), (0x3ef2820, 0x3ef2aa8), (0x5c525c0, 0x5c52667)]
for lo, hi in bounds:
    assert (lo, hi) in extents
    for i in md.disasm(read_va(data, lo, hi-lo), lo):
        actual[f"{i.address:x}"] = f"{i.mnemonic} {i.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text(), object_pairs_hook=_strict_object_pairs_271_0239)
def matches(values):
    return all(values.get(k) == v for k, v in expected.items())
assert matches(actual)
for key in tuple(expected)[::max(1,len(expected)//6)]:
    assert not matches({**actual,key:"nop.invalid-control"})
print(f"{len(expected)} selected native instructions matched in {len(bounds)} indexed ranges")

import struct

def _strict_object_pairs_271_0239(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj

rela = next(s for s in sections if s["name"] == ".rela.dyn")
rels = {a: t for a, typ, t in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if typ == 8}
def rip(site, length):
    return site + length + struct.unpack("<i", read_va(data, site+length-4, 4))[0]
assert rels[rip(0x3ef2a71, 6)] == 0x5c525c0
table = rels[rip(0x3ef29ae, 7)]
assert struct.unpack("<309d", read_va(data, table, 8*309)) == tuple(float(f"1e{i}") for i in range(309))
assert struct.unpack("<d", read_va(data, rip(0x3ef296a, 8), 8))[0] == 1e308
print("Both caller edges, cold overflow target and all 309 power-table entries verified.")
