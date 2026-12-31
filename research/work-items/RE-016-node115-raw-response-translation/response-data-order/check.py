"""Forwarded error object key order, from the repository root."""
import itertools
import json
from pathlib import Path
import runpy

here = Path(__file__).resolve().parent
base = runpy.run_path(str(here.parent/"response-result-selection/check.py"))
inspect, table, imm, ins, read, compare = (
    base[k] for k in ("inspect","table","imm","ins","read","compare"))
inspect([0x16fd260,0x16b5100,0x16fe4e0,0x16fccd0,0x172d810,0x17023b0,0x173ea10,0x173edc0],
        [(0x16fd39d,0x16fd43f),(0x16b5117,0x16b521f),(0x16b52ab,0x16b52cd),
         (0x16b532e,0x16b534b),(0x16b53d0,0x16b53ff),(0x16b5457,0x16b5472),
         (0x16fe4e0,0x16fe555),(0x16fe5b6,0x16fe5f6),(0x16fe651,0x16fe663),
         (0x16fcce4,0x16fcd68),(0x172db22,0x172dbef),(0x172dca9,0x172dda1),
         (0x17023d1,0x17023eb),(0x173ea10,0x173ea63),(0x173efe9,0x173f18c)])
assert [imm(a) for a in [0x16fd3dc,0x16b5153,0x16b52b9,0x16b5346,0x16b53d6,
        0x16fcd17,0x16fcd5f,0x16b546d,0x17023e6,0x173ea5e,0x173f0d5]] == [
        0x16b5100,0x16fe4e0,0x16fd260,0x172d810,0x16fccd0,
        0x16fe790,0x16fd260,0x172d810,0x173ea10,0x173edc0,0x173edc0]
assert table(0x47dec4,4)[:2]==[0x16fe50d,0x16fe5b6]
def rip(a):
    return a+ins[a].size+ins[a].disp
line, = [s for s in base["relocs"] if s.startswith(f"{rip(0x172db48):016x} ")]
print(line)
assert "bcmp@" in line
stride=imm(0x172dd3b)
offset=ins[0x172dbca].disp
assert stride==imm(0x172db2b)==imm(0x173f00a)==imm(0x173f0da)+offset
assert offset==imm(0x173f0a6)==imm(0x173f112)==24
assert rip(0x16fe51f)==rip(0x16fe5c4)==rip(0x16fe536)-14==rip(0x16fe5db)-14
marker=read(rip(0x16fe51f),imm(0x16fe515)).decode()
print(hex(rip(0x16fe51f)),marker.encode().hex())
assert marker=="$serde_json::private::RawValue"
left,comma,colon,right=[chr(imm(a)) for a in (0x173efe9,0x173f0ff,0x173f0c4,0x173f181)]
encode=lambda x:json.dumps(x,ensure_ascii=False,separators=(",",":"), sort_keys=True)
cases=[]
def add(wire,expected):
    for payload in ['[1,"",'+wire+']','{"data":'+wire+',"code":1,"message":""}']:
        cases.append(('{"error":'+payload+'}',"1/7/1//"+expected.encode().hex()))
changed=0
for n in range(5):
    for keys in itertools.product(["z","a","λ","","\n","a\0","Z",marker],repeat=n):
        if keys and keys[0]==marker:
            continue
        slots={}
        fields=[]
        first={}
        for i,k in enumerate(keys):
            val=encode([None,True,-1,[{"b":1,"a":0}]][i])
            key=r'"\u0061"' if i%2 and k=="a" else encode(k)
            fields.append(key+":"+val)
            slots[k]=val
            first.setdefault(k,val)
        changed+=slots!=first
        out=left+comma.join(encode(k)+colon+v for k,v in slots.items())+right
        add("{"+",".join(fields)+"}",out)
assert changed>0
print("first-wins mutations detected",changed)
for i in range(len(marker)):
    name=marker[:i]+chr(ord(marker[i])^1)+marker[i+1:]
    add(encode({name:1}),encode({name:1}))
add(r'[{"z":0,"a":true,"\u007a":{"q":1,"q":2}}]',r'[{"z":{"q":2},"a":true}]')
add(encode({str(i):i for i in reversed(range(512))}),encode({str(i):i for i in reversed(range(512))}))
compare(here.parent/"response-error-selection/probe.rs",cases)
