"""Link optional child records to the common occurrence and value fields."""
from pathlib import Path
import runpy

parent = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(parent / "runtime-profile-values/trace.py"))
img, fde, rel, span = (ctx[k] for k in ("img", "fde", "rel", "span"))
for start in (0x162c890, 0x163a070, 0x1667540, 0x1674f30):
    fde(start)
assert rel(0x1633e56, b"\xe8") == 0x1630c90
for pc, target in [(0x16311e3, 0x162c890), (0x1631c90, 0x163a070),
                   (0x163a239, 0x1667540)]:
    slot = rel(pc, b"\xff\x15")
    print(hex(slot), hex(img.relative[slot]))
    assert img.relative[slot] == target
assert span(0x162ce1d, 0x162ce57)[4:6] == b"--"
assert rel(0x1631290, b"\x0f\x84") == 0x16316a0
assert rel(0x163a116, b"\x0f\x85") == 0x163a215
span(0x163a1e2, 0x163a239)
assert rel(0x1667615, b"\x0f\x84") == 0x166772c
assert span(0x166772c, 0x166773d).endswith(bytes.fromhex("48ffc0498945f8"))
assert span(0x165019f, 0x16501a3).hex() == "488b58f0"
assert span(0x164eefb, 0x164ef2d).startswith(bytes.fromhex("49837df000"))
assert span(0x164ef0d, 0x164ef0f).hex() == "751e"
span(0x1650c72, 0x1650cc8)
assert rel(0x1650cc8, b"\xe8") == 0x16725e0
sites = {"write-user-clearinghouse-states": 0x5657ef3, "replica-cmds-style": 0x5659362}
for row in ctx["records"]["arguments"]:
    if row["rawFlags"] == "0x424":
        key = row["argument"]
        pc = int(row["registration"], 16)
        assert img.relative[rel(pc, b"\xff\x15")] == 0x1638840
        ptr = int(row["namePointer"], 16)
        assert span(ptr, ptr+len(key)).decode() == key
        sites[key] = pc - 210
assert len(sites) == 8
for key, pc in sites.items():
    bits = int.from_bytes(span(pc, pc+11)[7:], "little")
    print(key, hex(bits))
    assert bits == 0x424
    threshold, multiple = ctx["limit"][4], ctx["limit"][22]
    assert threshold == 2 and multiple == 2
    assert not bits & multiple and (bits ^ 2) & multiple
for vt, target in [(0x64aacf8, 0x564e0f0), (0x64aa908, 0x5659830)]:
    print(hex(vt), hex(img.relative[vt+40]))
    assert img.relative[vt+40] == target != img.relative[vt+24]
