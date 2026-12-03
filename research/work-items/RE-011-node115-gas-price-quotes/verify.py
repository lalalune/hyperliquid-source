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
bounds = [(0x2a05f60, 0x2a06528), (0x2cfeec0, 0x2cfef9d), (0x2cff320, 0x2cff3fd), (0x2d011b0, 0x2d0138f), (0x2d016d0, 0x2d018af), (0x2a2f0d0, 0x2a2fa1d), (0x2a25e50, 0x2a2679d), (0x2a53630, 0x2a53bd7), (0x2a4bed0, 0x2a4c477), (0x143e6d0, 0x143e8fe)]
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
relocations = {a: dest for a, kind, dest in struct.iter_unpack(
    "<QQq", data[rela["offset"]:rela["offset"] + rela["size"]]) if kind == 8}

def rip(site, prefix):
    opcode = bytes.fromhex(prefix)
    insn = read_va(data, site, len(opcode) + 4)
    assert insn.startswith(opcode)
    return site + len(insn) + struct.unpack_from("<i", insn, len(opcode))[0]

for site, name, wrapper_lea, callback in [
    (0x2a06083, b"eth_gasPrice", 0x2cfef28, 0x2d011b0),
    (0x2a06419, b"eth_bigBlockGasPrice", 0x2cff388, 0x2d016d0),
]:
    assert read_va(data, rip(site, "488d15"), len(name)) == name
    descriptor = rip(wrapper_lea, "488d05")
    assert relocations[descriptor + 32] == relocations[descriptor + 40] == callback
for site in (0x2a53751, 0x2a53880, 0x2a4bff1, 0x2a4c120):
    assert relocations[rip(site, "ff15")] == 0x143e6d0
print("2 named RPC registrations and 4 parent-fee helper calls verified")
