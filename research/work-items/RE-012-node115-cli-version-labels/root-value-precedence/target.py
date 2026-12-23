"""Replay registration, short lookup, and display edges against authenticated node #115."""
from pathlib import Path
import runpy

child = Path("research/work-items/RE-012-node115-cli-version-labels/pending-short-options")
shared = runpy.run_path(str(child / "target.py"))
rel, span, fde, flags, call = (shared[k] for k in ("rel", "span", "fde", "flags", "call"))
for va in (0x1637ae0, 0x16382c0, 0x1639750, 0x1638840):
    fde(va)
for lea, opcode, name, word, registration in (
    (0x564d9a0, b"\x48\x8d\x2d", b"chain", 0x425, 0x564daa5),
    (0x564dd11, b"\x4c\x8d\x3d", b"key", 0x424, 0x564de16),
):
    ptr = rel(lea, opcode)
    assert span(ptr, ptr + len(name)) == name
    flags(lea + 51, word)
    call(registration, 0x1638840)

call(0x1631089, 0x1637ae0)
for pc, cmp_pc, char in ((0x1637c35, 0x163048a, b"h"), (0x1637ea5, 0x16304bb, b"V")):
    store = span(pc, pc + 10)
    compare = span(cmp_pc, cmp_pc + 7)
    assert store[:2] == b"\xc7\x83" and compare[:3] == b"\x41\x3b\xae"
    assert store[2:6] == compare[3:]
    assert int.from_bytes(store[6:], "little") == char[0]
    assert (store[6] ^ 32) != char[0]
    print(char, "member", hex(int.from_bytes(store[2:6], "little")), "case flip", chr(store[6] ^ 32))
assert rel(0x16304e4, b"\xe8") == 0x1639750
assert rel(0x16304f8, b"\x0f\x85") == 0x1630b80
span(0x1631b16, 0x1631b4c)
call(0x1631e19, 0x16382c0)
special = span(0x16382c0, 0x163835a)
assert all(label in special for label in (b"help", b"vers", b"sion"))
assert rel(0x1631e31, b"\x0f\x85") == 0x1634435
