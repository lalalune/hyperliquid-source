"""Extend the runtime occurrence trace with child display and miss exits."""
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(parent / "runtime-interrupted-child/trace.py"))
img, fde, rel, span = (ctx[k] for k in ("img", "fde", "rel", "span"))
for pc, target in [(0x1631e19, 0x16382c0), (0x1631f8d, 0x1635940)]:
    fde(target)
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), hex(img.relative[slot]))
    assert img.relative[slot] == target
special = span(0x16382c0, 0x163835a)
for token in (b"help", b"vers", b"sion"):
    assert token in special
assert rel(0x1631e31, b"\x0f\x85") == 0x1634435
assert rel(0x163207a, b"\xe9") == 0x16344a0
