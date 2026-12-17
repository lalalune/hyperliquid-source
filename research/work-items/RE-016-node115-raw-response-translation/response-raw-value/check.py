"""RawValue through the forwarded wire caller. Static target inspection only."""
from pathlib import Path
import json
import runpy

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"response-result-selection/check.py"))
inspect, table, imm, ins, read, compare, slot = (
    base[k] for k in ("inspect","table","imm","ins","read","compare","slot"))
inspect([0x16b5100,0x16fe690,0x16fd260,0x1700d90,0x1700f00,0x16b4830,
         0x16c05a0,0x17077c0,0x1700a10,0x1705510,0x17061f0,0x17023b0,0x16fe920],
        [(0x16feceb,0x16fed2e),(0x1701808,0x170181d),(0x17023c7,0x17023eb),
         (0x16b51c9,0x16b522b),(0x16fe690,0x16fe77d),(0x16fd3dc,0x16fd45e),
         (0x1700d90,0x1700ea5),(0x1700f00,0x1700fd3),(0x1701087,0x17010b1),
         (0x170111f,0x17014b9),(0x17015f1,0x170160c),(0x170188e,0x170189c),
         (0x16b4857,0x16b48f6),(0x16b4a8e,0x16b4b23),(0x16b4c6f,0x16b4c74),
         (0x16b4cd6,0x16b4cdb),(0x16b4d73,0x16b4d78),(0x16b4e68,0x16b4e6d),
         (0x16c05a0,0x16c0691),(0x1707846,0x1707878),(0x1700a70,0x1700ab2),
         (0x1705524,0x170557d),(0x1706401,0x170644c)])
assert [imm(a) for a in [0x16b51e2,0x16b5205,0x16fd42a,0x1700ddd,0x1701087,0x17010aa,
        0x1701390,0x17013b2,0x16b48a0,0x16b4ab1,0x16b4ada,0x16b4b1e,
        0x16b4c6f,0x16b4cd6,0x16b4d73,0x16b4e68]]==[
        0x16fe690,0x1700d90,0x16fd806,0x1700f00,0x1705620,0x1700f00,
        0x16b4830,0x1700a10,0x16c05a0,0x17077c0,0x1700d90,0x1700f00,
        0x172d810,0x1705510,0x1700f00,0x172d810]
assert imm(0x16feceb)==18 and imm(0x16fecff)==0x16fd260
assert imm(0x1700f1f)==imm(0x17023c7) and imm(0x17012c4)==-5 and imm(0x17012cd)==0x1701808
assert table(0x47ded4,4)[:2]==[0x16fe6bd,0x16fe706]
dispatch=table(0x47e048,imm(0x1700f98)+1)
assert dispatch[0]==0x1700fb3 and dispatch[-1]==0x170134f
assert all(imm(a)==0x1700040 for a in [0x170114b,0x17011a2,0x1706401,0x1706447])
assert all(slot(a)==0x5c56b60 for a in [0x16c05d5,0x1705572,0x1701457,0x170786d])
def literal(a):
    return read(a+ins[a].size+ins[a].disp,16)
marker=literal(0x16c062a)[:14]+literal(0x16c0622)
assert marker==literal(0x16c067a)+literal(0x16c0672)[2:]==read(0x47c3e0,imm(0x16c060d))
print("marker",marker.hex())
marker=marker.decode()
budget=imm(0x1700dd3)>>8
assert budget==128 and imm(0x1700fcd)==imm(0x1701369)==0x170188e
mask=imm(0x1700e41)
assert mask==imm(0x1700f40) and imm(0x1700e78)==22
ws={chr(x) for x in range(imm(0x1700e55)+1) if mask>>x&1}
print("whitespace",sorted(map(ord,ws)))
enc=lambda obj:json.dumps(obj,separators=(",",":"),ensure_ascii=False)
cases=[]
def add(raw,out=None):
    obj=enc({marker:raw})
    for wire in ['{"error":[1,"",'+obj+']}',
                 '{"error":{"data":'+obj+',"message":"","code":1}}']:
        cases.append((wire,"mismatch" if out is None else "1/7/1//"+out.encode().hex()))
for value in [None,False,True,1,2**64-1,-2**63,-0.0,1.25,"λ\n",[],{},[None,{"z":"a"}]]:
    token=enc(value)
    add(token,token)
    for x in range(128):
        c=chr(x)
        # Spaces isolate suffixes from any numeric continuation.
        for raw in (token+" "+c,c+" "+token):
            add(raw,token if c in ws else None)
for raw in [None,True,1,[],{},"","[1,]","{","01","1e309","--0",r'"\ud800"',"true false",
            enc({marker:"[]","x":1}),enc({marker:1})]:
    add(raw)
for raw,out in [("-0","-0.0"),("1.25e2","125.0"),(r'{"z":1,"a":[],"\u007a":2}','{"z":2,"a":[]}'),
                (enc({marker:enc({marker:"true"})}),"true"),
                (enc({"x":1,marker:"no"}),enc({"x":1,marker:"no"})),
                (enc([{marker:"null"}]),"[null]")]:
    add(raw,out)
for n in range(budget+3):
    for op,cl in [("[","]"),('{"x":',"}")]:
        raw=op*n+"0"+cl*n
        add(raw,raw if n<budget else None)
for k in [enc(marker),enc(marker).replace("$",r"\u0024")]:
    obj="{"+k+':"null"}'
    wire='{"error":[1,"",'+obj+']}'
    cases.extend([(wire,"1/7/1//6e756c6c"),(wire+"!","tail/"+str(len(wire))),
                  (wire[:-3]+',"x":1}]}',"mismatch"),
                  (wire.replace('"null"','"!"')+"!","mismatch"),
                  (wire[:-1]+',"result":"'+"ff"*32+'"}',"ok/"+"ff"*32)])
add("["*126+enc({marker:"["*127+"0"+"]"*127})+"]"*126,"["*253+"0"+"]"*253)
compare(here.parent/"response-error-selection/probe.rs",cases)
