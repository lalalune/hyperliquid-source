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
bounds = [(0x3d48180, 0x3d48321), (0x3d48330, 0x3d484e5), (0x3d484f0, 0x3d48679), (0x4303530, 0x4303701)]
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
from base64 import b64encode, urlsafe_b64encode
rela = next(s for s in sections if s["name"] == ".rela.dyn")
rels = {a: t for a, typ, t in struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"]+rela["size"]]) if typ == 8}
def rip(site, length):
    return site + length + struct.unpack("<i", read_va(data, site+length-4, 4))[0]
for lea, call in [(0x3d481f9, 0x3d4820e), (0x3d483a0, 0x3d483b5), (0x3d48568, 0x3d4857d)]:
    assert rip(lea, 7) == 0x7bd3aa and rip(call, 5) == 0x4303530
assert rels[rip(0x43035e4, 6)] == 0x1607710
assert rels[rip(0x4303639, 6)] == 0x16815e0
engine = read_va(data, 0x7bd3aa, 323)
assert engine == read_va(data, 0x5f405b, 323)
assert hashlib.sha256(engine).hexdigest() == "1f212a9c12e26c282381cd68d17e152199e8be39d05e2c0858a242269d568661"
assert engine[0] == 1
print("three callers select the same verified STANDARD/PAD engine")
from comparison import samples, project
rows = samples()
for raw in rows:
    assert project(raw, engine[3:67], True) == b64encode(raw)
    assert project(raw, engine[3:67], False) == b64encode(raw).rstrip(b"=")
assert project(bytes.fromhex("fbff"), engine[3:67], True) != urlsafe_b64encode(bytes.fromhex("fbff"))
print(f"Base64 buffer, alphabet and padding matched for {len(rows)} inputs")
