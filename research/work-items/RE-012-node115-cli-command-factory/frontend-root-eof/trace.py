"""RE-012 #115 result kind classification in the entry caller."""
import runpy
from pathlib import Path

p = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(p / "frontend-root-terminator/trace.py"))
span, rel, img, fde = (ctx[k] for k in ("span", "rel", "img", "fde"))
fde(0x2ae41e0)
kind = span(0x16349b6,0x16349ba)[3]
compare = span(0x2ae6092,0x2ae6096)
assert compare.hex() == "04f13c02"
assert rel(0x2ae6096,b"\x0f\x83") == 0x2ae61be
slot = rel(0x2ae62f9,b"\xff\x15")
assert img.relative[slot] == 0x1680e80
print(hex(slot),hex(img.relative[slot]))
fde(img.relative[slot])
for limit in (compare[3],compare[3]^1):
    success = [i for i in range(256) if ((i+compare[1]) & 255) < limit]
    print("threshold",limit,"fallthrough",success,"diagnostic",kind not in success)
    assert success == ([15,16] if limit == 2 else [15,16,17])
    assert kind == 12 and kind not in success
