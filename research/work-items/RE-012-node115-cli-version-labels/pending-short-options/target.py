"""Static checks for the short-option route. Run from the project root."""
from pathlib import Path
import runpy

shared = runpy.run_path(str(Path(__file__).resolve().parent.parent.parent / "RE-012-node115-cli-command-factory/child-switches/check.py"))
img, span, rel, fde, args = (shared[k] for k in ("img", "span", "rel", "fde", "args"))
for va in (0x564d700, 0x564e1a0, 0x5656bf0, 0x1630c90, 0x162c890,
           0x16300c0, 0x1673b90, 0x164df60, 0x163a070):
    fde(va)


def call(pc, dest):
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), "->", hex(img.relative[slot]))
    assert img.relative[slot] == dest


def flags(pc, expected):
    raw = span(pc, pc + 11)
    assert raw[:3] == bytes.fromhex("c78424")
    word = int.from_bytes(raw[7:], "little")
    assert word == expected
    for mask in (32, 4096, 8192):
        assert (word ^ mask) & 0x3020 != 32
    assert word & 0x3020 == 32


for a in args:
    if a["rawFlags"] == "0x424":
        key = a["argument"]
        pc = int(a["registration"], 16)
        ptr = int(a["namePointer"], 16)
        print(a["command"], key)
        assert span(ptr, ptr + len(key)).decode() == key
        flags(pc - 210, 0x424)
        call(pc, 0x1638840)
for pc in (0x5657ef3, 0x5659362):
    flags(pc, 0x424)
assert rel(0x1633e56, b"\xe8") == 0x1630c90
call(0x1631c90, 0x163a070)
span(0x163a366, 0x163a382)
call(0x16311e3, 0x162c890)
span(0x162cdfe, 0x162ce57)
def branch8(pc, op, target):
    code = span(pc, pc + 2)
    assert code[0] == op and pc + 2 + int.from_bytes(code[1:], "little", signed=True) == target


branch8(0x162ce1b, 0x72, 0x162ce2f)
branch8(0x162ce2d, 0x74, 0x162ce51)
assert span(0x162ce51, 0x162ce55).hex() == "4080f501"
assert rel(0x1631290, b"\x0f\x84") == 0x16316a0
call(0x163180c, 0x16300c0)
span(0x163040a, 0x1630493)
assert rel(0x1630463, b"\x0f\x84") == 0x163071a
span(0x163071a, 0x16307c0)
assert rel(0x16307c0, b"\xe8") == 0x1673b90
assert rel(0x1631843, b"\x0f\x85") == 0x16331b9
call(0x16343d1, 0x164df60)

# Decode only the length and single-prefix comparisons on the ordinary
# path, with [rsp+0xc] zero. Double-dash dispatch is a distinct path.
length = span(0x162ce12, 0x162ce16)
prefix = span(0x162ce29, 0x162ce2d)
assert length[:3].hex() == "4883f8" and prefix[:3].hex() == "41803e"
tokens = [b"-", b"-1", b"-x", b"-xh", b"-vV", "-λ".encode(), b"x-", b""]
def decisions(n, first):
    return [int(len(t) >= n and t[0] == first) for t in tokens]


expected = [0, 1, 1, 1, 1, 1, 0, 0]
assert decisions(length[-1], prefix[-1]) == expected
print(tokens, expected)
for n, char in [(length[-1] ^ 1, prefix[-1]), (length[-1], prefix[-1] ^ 1)]:
    changed = decisions(n, char)
    print("mutated immediate", n, char, changed)
    assert changed != expected
span(0x16303eb, 0x16303ef)
fmt = rel(0x1630730, b"\x48\x8d\x35")
assert span(fmt, fmt + 4) == b"\x01-\xc0\x00"
message = rel(0x1673d77, b"\x48\x8d\x35")
raw = span(message, message + 76)
assert raw == b"\xc0\x11 Found argument '\xc0\x37' which wasn't expected, or isn't valid in this context"
print("diagnostic", raw[3:19].decode() + "-x" + raw[21:].decode())
