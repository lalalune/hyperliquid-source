"""Check the nested 20-byte history projection on the selected short-sort path in the pinned ELF."""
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
for start, end in [(0x2af6580,0x2af714c), (0x22bad90,0x22baf8e), (0x2506ac0,0x2506b50),
                   (0x2387b20,0x2387d36), (0x26c8910,0x26c89fe), (0x1cdcdb0,0x1cdd5f9)]:
    assert (start, end) in bounds
    for ins in disassembler.disasm(read_va(data, start, end - start), start):
        instructions[f"{ins.address:x}"] = f"{ins.mnemonic} {ins.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
assert all(instructions.get(k) == op for k, op in expected.items())
for address in ("2387ce9","26c898a","1cdd014"):
    changed = {**instructions, address: "nop"}
    assert any(changed.get(k) != op for k, op in expected.items())
# Bind the short comparator using the dynamic symbol table, not a proximity label.
sections_by_name = {row["name"]: row for row in sections}
def section_bytes(name):
    row = sections_by_name[name]
    return data[row["offset"]:row["offset"] + row["size"]]
relocations = {va: (info, addend) for va, info, addend in struct.iter_unpack("<QQq", section_bytes(".rela.dyn"))}
info, _ = relocations[0x64dfb50]
assert info & 0xffffffff == 6
symbol = struct.unpack_from("<I", section_bytes(".dynsym"), 24 * (info >> 32))[0]
assert section_bytes(".dynstr")[symbol:].split(b"\0",1)[0] == b"memcmp"
assert relocations[0x64e4df8] == (8,0x4f3cef0)
print(f"{len(expected)} instructions, imported memcmp and distinct long-sort relocation matched")
