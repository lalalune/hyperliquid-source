"""RE-012 root option bounds and missing-value branch, linked ELF VAs."""
import runpy
from pathlib import Path

root = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(root / "validator-reason/check.py"))
img, span, rel, fde = (ctx[k] for k in ("img", "span", "rel", "fde"))
for pc in (0x564d700, 0x1638840, 0x1630c90, 0x164df60, 0x16725e0):
    fde(pc)
for name, pc, base, init, flags, reg in (
    (b"chain", 0x564d9a0, 0x4c0, 0x564d7ef, 0x564d9d3, 0x564daa5),
    (b"key", 0x564dd11, 0x270, 0x564db64, 0x564dd44, 0x564de16),
):
    ptr = rel(pc, bytes.fromhex("488d2d" if name == b"chain" else "4c8d3d"))
    assert span(ptr, ptr + len(name)) == name
    for i, field in enumerate((32, 48, 64)):
        addr = init + 12*i
        raw = span(addr, addr+12)
        assert raw == bytes.fromhex("48c78424") + (base+field).to_bytes(4,"little") + bytes(4)
    bits = int.from_bytes(span(flags, flags+11)[-4:], "little")
    assert bits == (0x425 if name == b"chain" else 0x424)
    assert img.relative[rel(reg, b"\xff\x15")] == 0x1638840
    print(name, hex(bits), "registration", hex(0x1638840))
for a, b in [(0x564d8cc,0x564d8e4),(0x564d906,0x564d91e),(0x564da3b,0x564da56),
             (0x564dc3d,0x564dc55),(0x564dc77,0x564dc8f),(0x564ddac,0x564ddc7)]:
    span(a,b)
assert rel(0x1633e56,b"\xe8") == 0x1630c90
assert rel(0x1633e6d,b"\x0f\x85") == 0x163451b
assert img.relative[rel(0x16343d1,b"\xff\x15")] == 0x164df60
assert span(0x165019f,0x16501a3).hex() == "488b58f0"
for pc, cmp, op, dst in [
    (0x16501a3,"837d2001",0x85,0x1650aaa),
    (0x1650aaa,"807d3000",0x84,0x1650ba5),
    (0x1650ba5,"807d4000",0x84,0x1650c72),
    (0x1650c72,"4885db",0x85,0x16510cd),
]:
    branch = pc + len(cmp)//2
    assert span(pc,branch).hex() == cmp
    assert rel(branch,bytes([15,op])) == dst
    print(hex(pc), "branch", hex(dst))
span(0x1650c7b,0x1650cc8)
assert rel(0x1650cc8,b"\xe8") == 0x16725e0
msg = rel(0x167273d,bytes.fromhex("488d35"))
reason = span(msg,msg+61)
assert b"requires a value but none was supplied" in reason
print(reason)
op = img.read(0x1650c76,1)[0]
for byte in (op, op ^ 1):
    bypass = [bool(n) == (byte == 0x85) for n in (0,1)]
    print(hex(byte), "bypass for zero and one", bypass)
    assert bypass == ([False,True] if byte == op else [True,False])
