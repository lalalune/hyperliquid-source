"""Wrong whole argument vs wrong array item. No target execution."""
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
item = runpy.run_path(str(parent / "invalid-byte-type/check.py"))
api, base, imm, literal, template = (item[k] for k in ("api","base","imm","literal","template"))
api["inspect"]([0x1702c60,0x1700a10,0x16f0fb0,0x5c4f380],[
    (0x1702c77,0x1702d65),(0x1702e39,0x1702e86),(0x1702eee,0x1702f0d),
    (0x1702f46,0x17031fc),(0x1703217,0x170327c),(0x1703316,0x1703320),
    (0x1700a10,0x1700ab6),(0x16f0fb0,0x16f0fc9),(0x5c4f49f,0x5c4f4be),
    (0x5c4f537,0x5c4f577)])
dispatch=base["table"](0x47e12c,33)
assert [dispatch[ord(c)-91] for c in "fnt{"]==[0x170314e,0x1702f5b,0x1702fd1,0x1703049]
assert [imm(a) for a in [0x17031ce,0x1702fc7,0x170303d,0x170307a]]==[0,7,256,11]
assert imm(0x1702d1e)==imm(0x1702e57)==0x1700040
assert [imm(a) for a in [0x170322e,0x170323a]]==[1,2]
assert base["slot"](0x5c4f54a)==0x1689420
assert base["slot"](0x5c4f4b2)==0x1689590
for call,load in [(0x1703090,0x170307f),(0x17031e6,0x17031d5),(0x170325c,0x170324b)]:
    assert base["slot"](call)==0x5c54bd0
    i=api["ins"][load]
    assert i.address+i.size+i.disp+24==0x640b638
row,=[r for r in base["relocs"] if r.startswith("000000000640b638 ")]
print(row)
assert row.endswith("16f0fb0")
expected=literal(0x16f0fbb,imm(0x16f0fc2)).decode()
assert imm(0x17030e8)==0x1700a10 and imm(0x1700a8b)==ord('}')
assert imm(0x170312a)==imm(0x1702f56)==0x1703270
assert imm(0x1703276)==0x1703316 and imm(0x170331b)==0x17031ef
assert imm(0x17031f2)==0x173ed60
ws={chr(i) for i in range(64) if imm(0x1700a2b)>>i&1}
assert ws==set(' \r\t\n')
integer=template(0x5c4f55d,14)
rows=[]
for token,kind in item["items"][:3]:
    rows.append((token,item["outer"].format(kind,expected),token))
for n in [-2**63,-257,-1,0,1,255,256,2**63,2**64-1]:
    rows.append((str(n),item["outer"].format(integer.format(n),expected),str(n)))
for space in ["","  ","\r\n\t"," "*128]:
    for body in ["",'"a":0','"界":[{}]']:
        raw="{"+space+body+"}"
        consumed="{"+space+("}" if not body else "")
        rows.append((raw,item["outer"].format(item["obj"],expected),consumed))
print("consuming entire nonempty map changes",sum(raw!=end for raw,_,end in rows)*12,"single responses")
item["h"]["compare"](rows)
