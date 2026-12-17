from pathlib import Path
from hashlib import sha256
import json
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

here = Path(__file__).resolve().parent
repo = here.parents[2]
sys.path.insert(0, str(repo / "tools"))
from freeze_snapshot_115 import read_va
from elf_index import unwind_index
from fde_extents import eh_frame_records

data = (repo / "artifacts/node/115/hl-node").read_bytes()
assert sha256(data).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, header = unwind_index(data)
indexed = {(r["start"], r["fde"]) for r in header}
extents = {(r["start"], r["end"]) for r in eh_frame_records(data, sections)[1]
           if (r["start"],r["fde"]) in indexed}
ranges = [
    (0x162B390, 0x162B8AB), (0x1626890, 0x1626A64), (0x1626A70, 0x1626D1F),
    (0x16239C0, 0x1623E50), (0x1623E50, 0x1624172), (0x1624B70, 0x1624BB6),
    (0x16242B0, 0x162464C),
]
md = Cs(CS_ARCH_X86, CS_MODE_64)
observed = {}
for lo, hi in ranges:
    assert (lo, hi) in extents
    observed.update({f"{i.address:x}": f"{i.mnemonic} {i.op_str}".rstrip()
                     for i in md.disasm(read_va(data,lo,hi-lo),lo)})
wanted = json.loads((here / "instructions.json").read_text())
def matches(values):
    return all(values.get(ip) == insn for ip, insn in wanted.items())

assert matches(observed)
for address, changed in [
    ("1623bce", "jl 0x1623ca6"),  # invert handling of equal annual boundaries
    ("1624074", "jl 0x16240c0"),  # drop the inclusive upper fold boundary
    ("162b63c", "call 0x1626890"),  # incorrectly use UTC selector for local civil time
]:
    assert address in wanted and not matches({**observed, address: changed})
print(f"{len(wanted)} selected instructions verified across {len(ranges)} node #115 extents, 3 negative controls rejected.")
