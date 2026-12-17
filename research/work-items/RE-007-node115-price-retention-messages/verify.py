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
bounds = [(0x366ce20, 0x366d1fe), (0x3d987f0, 0x3d98b32), (0x447c620, 0x447c7c4), (0x46f3b70, 0x46f3ba3), (0x3d66320, 0x3d6636e), (0x44e5c20, 0x44e5c53), (0x35c2d20, 0x35c2d4f), (0x1688740, 0x1688774), (0x1688a20, 0x1688b1b)]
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

from freeze_snapshot_115 import relative_relocations
rel=relative_relocations(data)
assert [rel[a] for a in [0x64e8090,0x64e8098,0x64e5a68,0x64e8c68,0x64e8090,0x64e8098]]==[0x46f3b70,0x3d66320,0x44e5c20,0x35c2d20,0x46f3b70,0x3d66320]
assert rel[0x64e0270]==0x1688a20 and rel[0x64e0a78]==0x1688740
assert 0x46f3b93-0x42b833c==0x44e5c43-0x40aa3ec==0x43b857
assert read_va(data,0x43b857,2)==bytes([192,0])
print("both numeric placeholders and six format argument slots matched")
