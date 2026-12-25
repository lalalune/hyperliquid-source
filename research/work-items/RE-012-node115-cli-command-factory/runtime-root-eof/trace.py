"""RE-012. Follow long-option success through scanner EOF on #115."""
import runpy
from pathlib import Path

base = Path(__file__).resolve().parent.parent
ctx = runpy.run_path(str(base / "validator-reason/check.py"))
img, span, rel, fde = (ctx[k] for k in ("img", "span", "rel", "fde"))
for pc in (0x1630c90, 0x163a070, 0x166abb0, 0x16462d0):
    fde(pc)
assert span(0x163112d,0x1631139).hex() == "48c784246002000000000000"
assert img.relative[rel(0x1631c90,b"\xff\x15")] == 0x163a070
assert span(0x1631c96,0x1631ca0).hex() == "488b5c24704c8b6c2478"
for start,end in [(0x163a366,0x163a39f),(0x1631cc0,0x1631d21),
                  (0x16326f0,0x16326f8),(0x163290b,0x1632945),
                  (0x1631865,0x1631888),(0x1631140,0x16311a7),
                  (0x1632e4e,0x1632e5d),(0x1632f83,0x1632fd3),
                  (0x1633394,0x16333ac)]:
    span(start,end)
assert rel(0x1632945,b"\x0f\x83") == 0x1631865
assert rel(0x1631870,b"\x0f\x84") == rel(0x1631883,b"\xe9") == 0x1631140
assert rel(0x1631177,b"\x0f\x84") == rel(0x16311a1,b"\x0f\x84") == 0x1632f83
assert rel(0x1632fa2,b"\x0f\x85") == rel(0x16333a6,b"\x0f\x84") == 0x1633f3e
assert rel(0x1632fcd,b"\x0f\x84") == 0x1633394
for site in (0x1632fc5,0x163339e):
    assert img.relative[rel(site,b"\xff\x15")] == 0x166abb0
table = rel(0x166abb7,bytes.fromhex("488d15"))
for index,code in [(28,"d0e82401c3"),(26,"c0e8072401c3")]:
    row = table + 4*index
    case = table + int.from_bytes(span(row,row+4),"little",signed=True)
    assert span(case,case+len(code)//2).hex() == code
bits = int.from_bytes(span(0x163a560,0x163a56b)[-4:],"little")
bits |= span(0x564de4b,0x564de53)[-1]
assert bits == 0x1020780
assert rel(0x16333f0,b"\xe8") == 0x16462d0
assert span(0x16349b6,0x16349ba).hex() == "c641300c"
for addr in (0x163a37a,0x163a32e):
    tag = int.from_bytes(span(addr,addr+8)[4:],"little")
    assert ((tag-2) % (1<<64)) >= 4
    print("scanner continues for",tag)
for word,expected in [(bits,True),(bits^128,False),(bits^2,False)]:
    renders = not (word & 2) and bool(word & 128)
    print(hex(word),"root help",renders)
    assert renders == expected
