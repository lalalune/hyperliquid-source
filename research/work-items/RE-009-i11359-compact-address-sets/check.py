#!/usr/bin/env python3
"""Check corresponding first/next steps of the two #115 address set visitors."""
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from freeze_snapshot_115 import read_va

if not __debug__:
    raise SystemExit("Assertions are required")
image=(ROOT / "artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(image).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sections, index = unwind_index(image)
_, frames = eh_frame_records(image, sections)
indexed={(r["start"], r["fde"]) for r in index}

# ELF VAs in the slot 7 body. All matching instructions in slot 44 are
# 0x470 bytes earlier, including the same relative empty-count jump.
pins = {
    0x5330fab: "4c8b4710",         # count
    0x5331020: "488b07",           # root
    0x533102c: "4d85c0",           # test count
    0x533102f: "400f94c64008d60f8565020000",
    0x5331043: "4c8b7f08",         # height
    0x533106e: "4b8d04b6488d048508000000",
    0x53310bf: "410fb78de6000000", # number of members in a node
    0x5331100: "4d8bade8000000",   # first child
    0x5331190: "498b6d00",         # parent
    0x53311a0: "450fb7b5e4000000", # parent edge
    0x53311be: "4a8d0cf5f0000000", # next child at 0xe8+8*(slot+1)
    0x53312a1: "31dbeb18",         # bypass member iteration
    0x53312bd: "4c89442420",       # collect count
}
for shift in (0,0x470):
    start=0x5330f90-shift
    frame,=[r for r in frames if r["start"] == start and (start,r["fde"]) in indexed]
    for va, raw in pins.items():
        address=va-shift
        n=len(raw)//2
        assert start<=address and address+n<=frame["end"]
        assert read_va(image,address,n).hex()==raw,hex(address)
    print(f"{len(pins)} spans verified in FDE {start:#x}..{frame['end']:#x}")
