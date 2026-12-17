#!/usr/bin/env python3
"""Check the four #115 ordered map iterator layouts without executing them."""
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

from freeze_snapshot_115 import rip_target

# The earlier ring checks bind the descriptor dispatch. Follow each
# alternate call into the actual iterator for the selected raw visitor.
calls = {
    0x4DA3095: 0x5133940,
    0x4D9E945: 0x5133D90,
    0x4D9E1B5: 0x5133D90,
    0x4D9FFD5: 0x51356D0,
    0x3C562C5: 0x37CA6C0,
}
for site, target in calls.items():
    assert rip_target(image, site, b"\xe8", 5) == target

# iterator, count, edges, first returned key and value arithmetic
bodies = (
    (0x5133940, 0x13e, 0x140, "488d0489488d04824883c060488d54ca08"),
    (0x5133d90, 0x1ee, 0x1f0, "488d0489488d0482480510010000488d0c49488d54ca08"),
    (0x51356d0, 0x246, 0x248, "488d0492488d048148056801000048c1e2054801ca"),
    (0x37ca6c0, 0xe6, 0x1d0, "4c8d0c894a8d048a4883c0084a8d0c89488d940ae8000000"),
)
assert {b[0] for b in bodies} == set(calls.values())
for start, count, edges, item in bodies:
    frame, = [r for r in frames if r["start"] == start and (start, r["fde"]) in indexed]
    special = start == 0x51356d0
    def pin(offset, encoding):
        raw = bytes.fromhex(encoding)
        assert start + offset + len(raw) <= frame["end"]
        assert read_va(image, start + offset, len(raw)) == raw, hex(start + offset)

    def le(n):
        return n.to_bytes(4, "little").hex()

    pin(1, "488b47404885c07439")  # remaining member count
    pin(0x2b, ("0fb788" if special else "0fb790") + le(count))
    pin(0x70, "488b80" + le(edges))  # initial left descent
    pin(0x100, "488b8860010000" if special else "488b10")  # parent
    pin(0x113 if special else 0x10f, ("0fb790" if special else "0fb788") + le(count - 2))
    pin(0x11d if special else 0x119, ("663b91" if special else "663b8a") + le(count))
    pin(0x12b if special else 0x127, ("488d04d1" if special else "488d04ca") + "4805" + le(edges + 8))
    pin(0x1d1 if special else 0x1c1, item + "4c89470848c74710000000004889771859c3")
    print(f"FDE {start:#x}..{frame['end']:#x}, count +{count:#x}, children +{edges:#x}")
