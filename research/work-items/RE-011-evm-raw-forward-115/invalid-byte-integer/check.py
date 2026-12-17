"""Project integer range failures through the same response and position path as hex."""
import runpy
from pathlib import Path

here = Path(__file__).resolve().parent
hex_path = runpy.run_path(str(here.parent / "invalid-hex-value/check.py"))
hex_path["trace"]()
api,base,imm = (hex_path[k] for k in ("api","base","imm"))
api["inspect"]([0x1702c60,0x16ef140,0x1705750,0x1700040,0x16ffcf0,
                0x16f1010,0x5c4f380,0x1689420,0x1689590],[
    (0x1702d8f,0x1702e0b),(0x1702ec9,0x1702ef6),(0x1702f46,0x1702f5b),
    (0x16ef19b,0x16ef1e7),(0x17057f4,0x17058fd),(0x1700040,0x170006c),
    (0x17000a5,0x1700121),(0x1700150,0x170016c),(0x16ffd0a,0x16ffd26),
    (0x16ffd55,0x16ffd72),(0x16ffe58,0x16ffe62),(0x16fffb7,0x16fffc9),
    (0x16f1010,0x16f1029),(0x5c4f49f,0x5c4f4be),(0x5c4f537,0x5c4f577)])
for a,b in [(0x1702da3,0x16ef140),(0x16ef1a6,0x1705750),(0x170582a,0x1700040),
            (0x1700158,0x16ffcf0),(0x16ffd6c,0x16ffe58),(0x170589b,0x17058d7),
            (0x17058f8,0x1705865),(0x170586b,0x173ed60),(0x1705870,0x170583f),
            (0x16ef1b0,0x16ef1d2),(0x1702e05,0x1702ec9),(0x173ed6c,0x173ed8f)]:
    assert imm(a)==b
assert base["slot"](0x17058f2)==0x5c54c30
assert base["slot"](0x5c4f54a)==0x1689420
assert base["slot"](0x5c4f4b2)==0x1689590
tags=base["table"](0x945134,3)
assert tags[imm(0x17058dc)]==0x5c4f537 and tags[imm(0x170588e)]==0x5c4f49f
i=api["ins"][0x17058e1]
slot=i.address+i.size+i.disp+24
row,=[r for r in base["relocs"] if r.startswith(f"{slot:016x} ")]
print(row)
assert row.endswith("16f1010")
label=api["literal"](0x16f101b,imm(0x16f1022)).decode()
assert label=="u8"
outer=api["template"](0x5c54c78,31)
integer=api["template"](0x5c4f55d,14)
limit=imm(0x1705881)
assert limit==imm(0x1705895)==256
maximum=(imm(0x17000b3)+1)*10+imm(0x170011c)
assert maximum==2**64-1
rows=[]
for n in [-2**63,-2**63+1,-65536,-256,-1,limit,limit+1,65535,2**32,2**63-1,2**63,maximum]:
    detail=outer.format(integer.format(n),label)
    for valid in ["","0,","255, 1,\n ","0, "*128]:
        prefix="["+valid+"\t"+str(n)
        for suffix in ["]"," \n ,0]"," ,999,[0],null]"]:
            rows.append((prefix+suffix,detail,prefix))
hex_path["compare"](rows)
