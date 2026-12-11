"""Check both tree iterators and their actual callers in the pinned ELF."""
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
for start, end in [(0x239a110, 0x239a3c4), (0x239a690, 0x239a944), (0x2af6580, 0x2af714c)]:
    assert (start, end) in bounds
    for ins in disassembler.disasm(read_va(data, start, end - start), start):
        instructions[f"{ins.address:x}"] = f"{ins.mnemonic} {ins.op_str}".rstrip()
expected = json.loads(Path(__file__).with_name("instructions.json").read_text())
assert all(instructions.get(k) == op for k, op in expected.items())
for address in ("239a37e", "239a8f6", "2af6b9d"):
    changed = {**instructions, address: "nop"}
    assert any(changed.get(k) != op for k, op in expected.items())
print(f"{len(expected)} tree and producer instructions matched; three changed operands rejected")
