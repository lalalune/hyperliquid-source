#!/usr/bin/env python3
"""Static #115 FDE and byte checks only. No target code execution."""
import json
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("Assertions required")
HERE = Path(__file__).resolve().parent
TRAVERSAL = HERE.parent / "RE-009-node115-tracker-map-traversal"
sys.path.insert(0,str(TRAVERSAL))
from verify import Image, analyse, text

img = Image()
records = json.loads((TRAVERSAL / "records.json").read_text(encoding="utf-8"))
for va in (0x4da0520, 0x4d9eea0, 0x4d9f620, 0x4d9f9e0, 0x4d9dbc0, 0x4da35e0, 0x4da0160, 0x4da2320):
    fields, dispatch, loop = analyse(img, va)
    assert records["visitors"][hex(va)] == fields, hex(va)
    assert {"dispatch":dispatch, "loop":loop} == records["templates"]
    print(f"{va:#x}, stride {fields['stride']}, value {fields['value_offset']}, tree {fields['tree_iterator']}")

for start in (0x5ab9e60, 0x5aba900):
    end, digest, body = img.decode(start)
    instructions = {i.address - start:text(i) for i in body}
    for delta, expected in {
        0x0e:"mov rbx, qword ptr [rdi + 0x10]",
        0x1b:"mov r14, rdi",
        0x4e:"mov r15, qword ptr [r14 + 8]",
        0x57:"imul rbp, rbx, 0x68",
        0x96:"add r15, 0x68",
    }.items():
        assert instructions[delta] == expected, (hex(start + delta), instructions[delta])
    print(f"quorum FDE {start:#x}..{end:#x}, +8 data, +16 count, stride 104")
