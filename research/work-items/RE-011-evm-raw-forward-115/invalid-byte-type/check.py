"""Static unexpected-type dispatch and caller-level comparison."""
import json
import runpy
from pathlib import Path

parent = Path(__file__).resolve().parent.parent
h = runpy.run_path(str(parent / "invalid-hex-value/check.py"))
h["trace"]()
api, base, imm = (h[k] for k in ("api", "base", "imm"))
literal, template = api["literal"], api["template"]
api["inspect"]([0x1705750,0x17006b0,0x16f1010,0x5c54bd0,0x5c55110,0x5c4f380],[
    (0x17057ed,0x1705872),(0x17006b0,0x17009b0),(0x16f1010,0x16f1029),
    (0x5c54bd0,0x5c54c2e),(0x5c55117,0x5c55148),(0x5c4f397,0x5c4f3cf),
    (0x5c4f40d,0x5c4f42a),(0x5c4f607,0x5c4f624)])
if not (imm(0x170581b)==0x1705851 and imm(0x1705860)==0x17006b0):
    raise AssertionError()
if not (imm(0x17009a1)==imm(0x170586b)==0x173ed60):
    raise AssertionError()
if not (base["slot"](0x17007c0)==0x5c56b60):
    raise AssertionError()
if not (base["slot"](0x17008ca)==0x5c54bd0):
    raise AssertionError()
if not (base["slot"](0x5c54bf8)==0x5c55110):
    raise AssertionError()
i=api["ins"][0x1705851]
slot=i.address+i.size+i.disp+24
row,=[r for r in base["relocs"] if r.startswith(f"{slot:016x} ")]
print(row)
if not (row.endswith("16f1010")):
    raise AssertionError()
label=literal(0x16f101b,imm(0x16f1022)).decode()
dispatch=base["table"](0x47dfc4,33)
if not ([dispatch[ord(c)-91] for c in "fnt[{"]==[0x17006f8,0x170086b,0x17007f7,0x1700936,0x170092d]):
    raise AssertionError()
tags=base["table"](0x945134,12)
if not ([tags[imm(a)] for a in [0x17007e5,0x1700939,0x1700930]]==[0x5c4f590,0x5c4f607,0x5c4f40d]):
    raise AssertionError()
if not (imm(0x17008c3)==imm(0x5c5511f)==7):
    raise AssertionError()
if not ([imm(a) for a in [0x1700785,0x1700863]]==[0,256] and tags[0]==0x5c4f397):
    raise AssertionError()
outer=template(0x5c54c18,30)
boolean=template(0x5c4f3bc,14)
string=template(0x5c4f5b6,10)
null=literal(0x5c55133,imm(0x5c5513a)).decode()
seq=literal(0x5c4f612,imm(0x5c4f619)).decode()
obj=literal(0x5c4f418,imm(0x5c4f41f)).decode()
rows=[]
items=[("null",null),("true",boolean.format("true")),("false",boolean.format("false")),
       ("[]",seq),("[1,2]",seq),("{}",obj),('{"a":true}',obj)]
for s in ["", "é", "a,b", '"', "\\", "\n", "界"]:
    for raw in sorted({json.dumps(s), json.dumps(s,ensure_ascii=False)}):
        items.append((raw,string.format(json.dumps(s,ensure_ascii=False))))
for raw,kind in items:
    for prefix in ["[","[0, ","[255,1,\r\n  ","["+"0,"*128]:
        for tail in ["]"," ,256,null]"]:
            consumed=prefix+("" if kind in [seq,obj] else raw)
            rows.append((prefix+raw+tail,outer.format(kind,label),consumed))
if __name__=="__main__":
    h["compare"](rows)
