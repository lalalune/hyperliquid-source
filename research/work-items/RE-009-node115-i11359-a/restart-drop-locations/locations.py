# SPDX-License-Identifier: MIT
"""Only canonicalize target-backed Rust source locations in RDI."""
import contextlib
import io
from pathlib import Path
import struct
import sys

base=Path(__file__).resolve().parents[1]/"restart-drop-pairs"
sys.path.insert(0,str(base))
import pairs as p

root=(0x18802e0,0x4854da0)
prior=p.subprocess.check_output([sys.executable,"-B",str(base/"pairs.py")])
assert prior==(base/"offline.log").read_bytes()
print("baseline",p.hashlib.sha256(prior).hexdigest())
lines=p.subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True)
rel={}
for line in lines.splitlines():
    fields=line.split()
    if len(fields)>=3 and fields[2].startswith("R_X86_64_"):
        assert int(fields[0],16) not in rel
        rel[int(fields[0],16)]=fields[2:]

def location(a,raw,entries):
    if len(raw)!=24 or not 0x63f3c20<=a<=0x63f3c20+0xeb628-24 or a%8:
        return
    if a not in entries or any(x in entries for x in range(a+1,a+24)):
        return
    info=entries[a]
    if len(info)!=2 or info[0]!="R_X86_64_RELATIVE":
        return
    ptr=int(info[1],16)
    zero,size,line,column=struct.unpack("<QQII",raw)
    if zero or not 3<size<=512 or not line or not column or ptr<0x430400 or ptr+size>0x430400+0x76e640:
        return
    name=p.data[ptr:ptr+size]
    if name.endswith(b".rs") and all(32<=c<127 for c in name):
        return ptr,size,line,column

def record(a):
    return p.data[a-8192:a-8192+24]

original=p.references
seen={}
uses={}
def resolve(i):
    r=original(i)
    if r and r[0]=="rip" and i.bytes[:3]==bytes.fromhex("488d3d"):
        a=r[1]
        key=location(a,record(a),rel)
        if key:
            uses[i.address]=a
            return r[0],seen.setdefault(key,a),*r[2:]
    return r

log=io.StringIO()
p.references=resolve
with contextlib.redirect_stdout(log):
    results,good=p.graph(root)
p.references=original
assert (len(results),len(good),len(set(results[root][1])&good))==(375,313,32)
for a,b in sorted(good):
    assert (a,b)!=root
    print("static",hex(a),hex(b),"direct" if (a,b) in results[root][1] else "nested")
for status in sorted({v[0] for v in results.values()}):
    print("total",status,sum(v[0]==status for v in results.values()))
print("raw identical",sum(p.raw(a)==p.raw(b) for a,b in results))
count=0
for line in log.getvalue().splitlines():
    if line.startswith("rip "):
        _,x,u,t,y,v,w=line.split()
        a,b=uses.get(int(x,16)),uses.get(int(y,16))
        if a!=b and a and b and t==w:
            assert location(a,record(a),rel)==location(b,record(b),rel)
            print("locations",x,u,hex(a),y,v,hex(b))
            count+=1
        print("rip",x,u,hex(a) if a else t,y,v,hex(b) if b else w)
    else:
        print(line)
for key,a in sorted(seen.items()):
    group=sorted({b for b in set(uses.values()) if location(b,record(b),rel)==key})
    if len(group)<2:
        continue
    print("record",hex(key[0]),*key[1:],p.hashlib.sha256(p.data[key[0]:key[0]+key[1]]).hexdigest())
    for b in group:
        print(hex(b),record(b).hex(),*rel[b])
        assert location(b,record(b),{}) is None
        assert location(b,record(b),{b:[rel[b][0],hex(key[0]+1)]})!=key
        for k in [8,16,20]:
            raw=bytearray(record(b))
            raw[k]^=1
            assert location(b,raw,rel)!=key
    print("rejected absent relocation, changed pointer, length, line, column")
assert count==155
print("paired loads",count)
print("open",[(hex(a),hex(b),results[a,b][0]) for a,b in sorted(set(results[root][1])-good)])
