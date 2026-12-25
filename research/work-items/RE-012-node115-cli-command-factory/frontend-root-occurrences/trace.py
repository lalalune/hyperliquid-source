"""Root String option registration and deferred occurrence rejection, linked VAs."""
import runpy
from pathlib import Path

base = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(base / "frontend-interrupted-child/trace.py"))
img, fde, rel, span = (ctx[k] for k in ("img", "fde", "rel", "span"))
fde(0x564d700)
name = rel(0x564dd11, b"\x4c\x8d\x3d")
size = int.from_bytes(span(0x564dd18, 0x564dd2c)[-4:], "little")
assert span(name, name + size) == b"key"
bits = int.from_bytes(span(0x564dd44, 0x564dd4f)[-4:], "little")
vt = rel(0x564dd9d, b"\x48\x8d\x05")
span(0x564dda4, 0x564de16)
reg = rel(0x564de16, b"\xff\x15")
assert img.relative[reg] == 0x1638840
callback = img.relative[vt + span(0x1651585, 0x1651588)[2]]
print("registration", hex(img.relative[reg]), "callback", hex(callback))
assert callback == 0x564e0f0 != img.relative[vt + 24]
fde(callback)
body = span(callback, callback + 171)
assert (1 << 63).to_bytes(8, "little") in body
span(0x1633e56, 0x1633e73)
span(0x1633f01, 0x1633f53)
limit = span(0x1651a06, 0x1651a23)
threshold, multiple = limit[4], limit[22]
assert (bits, threshold, multiple) == (0x424, 2, 2)
for n, flags, expected in [(1, bits, False), (2, bits, True), (2, bits ^ multiple, False)]:
    reject = n >= threshold and not flags & multiple
    print("occurrences", n, "flags", hex(flags), "reject", reject)
    assert reject == expected
