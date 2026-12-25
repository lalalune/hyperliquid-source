"""Static front-end dispatch paths skipped in trailing mode."""
from pathlib import Path
import runpy

ctx = runpy.run_path(str(Path(__file__).resolve().parent.parent / "runtime-root-terminator/trace.py"))
span, rel, img, fde = (ctx[name] for name in ("span", "rel", "img", "fde"))
assert span(0x1633307, 0x163332e).endswith(b"help")
span(0x16317d2, 0x16317ed)
assert rel(0x16317ed, b"\x0f\x84") == 0x1631888
assert rel(0x16317f6, b"\x0f\x85") == 0x1631a16
for pc in (0x163180c, 0x1631e19):
    slot = rel(pc, b"\xff\x15")
    dest = img.relative[slot]
    print(hex(slot), hex(dest))
    fde(dest)
assert dest == 0x16382c0
body = span(dest, 0x163835a)
assert all(part in body for part in (b"help", b"vers", b"sion"))
assert rel(0x1631e31, b"\x0f\x85") == 0x1634435
