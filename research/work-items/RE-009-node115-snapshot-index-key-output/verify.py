"""Check the snapshot text writers and their conditional normal-return path in the pinned ELF."""
import struct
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
sections, index = unwind_index(data)
_, records = eh_frame_records(data, sections)
indexed = {(r["start"], r["fde"]) for r in index}
bounds = {(r["start"], r["end"]) for r in records if (r["start"], r["fde"]) in indexed}
disassembler = Cs(CS_ARCH_X86, CS_MODE_64)
instructions = {}
for start, end in [(0x46aa470,0x46aa566), (0x141e3a0,0x141e538), (0x1680500,0x16806c0),
                   (0x1689420,0x168952a), (0x168a370,0x168a427), (0x167e9d0,0x167eec1),
                   (0x1686260,0x16862b4), (0x141e7e0,0x141e8e7), (0x141e8f0,0x141e951)]:
    assert (start, end) in bounds
    for ins in disassembler.disasm(read_va(data, start, end - start), start):
        instructions[f"{ins.address:x}"] = f"{ins.mnemonic} {ins.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
assert all(instructions.get(k) == op for k, op in expected.items())
for address in ("16805a8","167ea59","141e835"):
    changed = {**instructions, address: "nop"}
    assert any(changed.get(k) != op for k, op in expected.items())
rel = next(r for r in sections if r["name"] == ".rela.dyn")
relocs = {va: dest for va, typ, dest in struct.iter_unpack("<QQq", data[rel["offset"]:rel["offset"] + rel["size"]]) if typ == 8}
for slot, target in [(0x64dfee8,0x168a370), (0x64df6c8,0x1689420), (0x64dfa00,0x167e9d0),
                     (0x63f3d68,0x141e8f0), (0x63f3d70,0x141e7e0)]:
    assert relocs[slot] == target
assert read_va(data,0x433517,3) == bytes.fromhex("c0c000")
assert read_va(data,0x46ea12,200) == "".join(f"{i:02}" for i in range(100)).encode()
print(f"{len(expected)} instructions, five callback relocations, all decimal pairs and descriptor matched")
