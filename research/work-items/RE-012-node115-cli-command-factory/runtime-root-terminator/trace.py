"""RE-012 root end-of-options, static linked VAs only."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "validator-reason"))
from check import fde, img, rel, span

for start in [0x564d700, 0x1630c90, 0x162c890, 0x166abb0, 0x1635bd0, 0x1673b90]:
    fde(start)
for pc, flags in [(0x564d9d3, 0x425), (0x564dd44, 0x424)]:
    assert int.from_bytes(span(pc, pc+11)[7:], "little") == flags
for pc, callee in [(0x16311e3, 0x162c890), (0x16311f5, 0x166abb0),
                   (0x163124a, 0x166abb0), (0x1631277, 0x1635bd0)]:
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), hex(img.relative[slot]))
    assert img.relative[slot] == callee
assert span(0x162ce1d, 0x162ce57)[4:6] == b"--"
span(0x16311e9, 0x163122b)
mask = int.from_bytes(span(0x163122b, 0x1631235)[2:], "little")
assert span(0x1631235, 0x1631238).hex() == "480908"
assert rel(0x1631238, b"\xe9") == 0x1631860
span(0x1631860, 0x1631883)
assert rel(0x1631883, b"\xe9") == 0x1631140
span(0x1631240, 0x1631252)
assert rel(0x1631252, b"\x0f\x85") == 0x1631a11
assert rel(0x1631287, b"\x0f\x84") == 0x1633307
assert rel(0x1633e56, b"\xe8") == 0x1630c90
span(0x166abb0, 0x166abc7)
table = rel(0x166abb7, b"\x48\x8d\x15")
for pc in [0x16311f0, 0x1631245]:
    index = span(pc, pc+5)[1]
    assert index == 37
    entry = table + index*4
    case = table + int.from_bytes(span(entry, entry+4), "little", signed=True)
    code = span(case, case+7)
    assert code.hex() == "48c1e8222401c3"
    assert mask >> code[3] == 1 and (mask ^ (1 << 34)) >> code[3] == 0
print("selector 37 reads bit 34, mutated mask fails")
span(0x1631a11, 0x1631a2a)
span(0x16320f5, 0x1632125)
span(0x16321ce, 0x16321d9)
for pc, dest in [(0x16321d9, 0x1632ad9), (0x1632aeb, 0x1634611),
                 (0x1634623, 0x1634712), (0x163474b, 0x163490a)]:
    span(pc-16, pc)
    assert rel(pc, b"\x0f\x84") == dest
span(0x1634712, 0x1634739)
span(0x163490a, 0x1634984)
assert rel(0x1634984, b"\xe8") == 0x1673b90
fmt = rel(0x1673d77, b"\x48\x8d\x35")
assert b"Found argument" in span(fmt, fmt+75)
span(0x1631140, 0x16311e3)
span(0x1632f83, 0x1632fa2)
span(0x164eefb, 0x164ef2d)
