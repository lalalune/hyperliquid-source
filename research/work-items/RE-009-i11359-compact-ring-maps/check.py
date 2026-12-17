#!/usr/bin/env python3
"""Check the #115 ring/map dispatch, span bounds, and row offsets."""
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

# Additional checks to the field-specific relocation and layout probes.
# (slot, collection VA, stride, value offset, split block, ordered row loop)
probes = (
    (49, 0x4da2e60, 32, 24,
     "5ead93a7bf91ac4c5031ce58d4949c1d5c8fb29879c2257c84931022a8a395ef",
     "4581f0ed4e7c7131784fb0e40a2f03d221536071c0bee588c17bae3514eff0a6"),
    (19, 0x4d9e710, 48, 24,
     "591f94c0e9bfa7cec9b934102714155f2e7783ba6ed0c9eaca8ea22551b2b8ee",
     "a1dbb9d15087e5f9445097e5f819967d52901094fa73ca0d1f0b74add343a463"),
    (21, 0x4d9df80, 48, 24,
     "591f94c0e9bfa7cec9b934102714155f2e7783ba6ed0c9eaca8ea22551b2b8ee",
     "a1dbb9d15087e5f9445097e5f819967d52901094fa73ca0d1f0b74add343a463"),
    (34, 0x4d9fda0, 56, 24,
     "3034f94f3a51d6f23aa833316428f7daee6f6c09dc2839c9044aedbb898e4c57",
     "54350ef70d02de0b02836a6d43a106fe6f576cb0a7cd2b14a9b133e33c0169fe"),
    (40, 0x3c56090, 41, 20,
     "479543f2acbc0543235742922e860fd1294bad310668b14a87b15acfd08576ac",
     "75a8b17e343e7680950c673c554575bf28707c9f54c6c6e52a46229bc0e96985"),
)
for slot, start, stride, value, split, loop in probes:
    frame, = [r for r in frames if r["start"] == start and (start, r["fde"]) in indexed]
    assert frame["end"] >= start + 0x226
    code = read_va(image, start, 0x226)
    # Map length +0x18. Seed the tag with ((1 << 63) - 8), add 8
    # after loading the first qword. Slot 49 swaps rbx and r15.
    assert code[0x11:0x1f].hex() == (
        "488b571848bbf8ffffffffffff7f" if slot == 49 else "488b571849bff8ffffffffffff7f"
    )
    assert code[0x52:0x62].hex() == (
        "4c8b3f4883c3084d85f60f848a000000" if slot == 49 else "488b1f4983c7084d85f60f8486000000"
    )
    assert hashlib.sha256(code[0xb4:0x19b]).hexdigest() == split
    assert hashlib.sha256(code[0x1e2:0x226]).hexdigest() == loop
    assert code[0x219:0x21d] == bytes((0x49, 0x8d, 0x45, stride))
    assert code[0x222:0x226] == bytes((0x49, 0x8d, 0x6d, value))
    print(f"slot {slot} FDE {start:#x}..{frame['end']:#x}, stride {stride}, value at +{value}")
