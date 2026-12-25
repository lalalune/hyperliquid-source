"""Follow the error display callback linked into the matched wrapper."""
import hashlib
import runpy
import struct
import subprocess
import sys
from pathlib import Path

base = Path("research/work-items/RE-009-second-checkpoint-copy-115")
d = runpy.run_path(str(base / "home-error-cleanup/compare.py"))["data"]
src, va = d["error"], 0x5ca84b0
read = d["read"]
def at(addr, size):
    return d["at"](d["image"], addr, size)

assert d["image"].exact_fde(va)[1] == va+631 and d["symbols"][src][0] == 631
a,b = read(src,631),at(va,631)
fields = {k-src:f for k,f in d["fields"].items() if src <= k < src+631}
mask = {k+i for k in fields for i in range(4)}
print("RE-009 #3910 IO display",hex(src),hex(va),d["symbols"][src])
print("residual", [(i,x,y) for i,(x,y) in enumerate(zip(a,b)) if x!=y and i not in mask])
print("edges",[(k,hex(d["dest"](b,va,k))) for k in fields])
edges = {
    29:0x948ca0,72:0x64df720,153:0x64e22f0,177:0x64df698,193:0x64df640,
    231:0x64df480,258:0x64df508,285:0x94a580,296:0x94a6d0,329:0x5ca7380,
    350:0x43b857,363:0x64df6f0,454:0x5cabde0,479:0x64e02e0,502:0x43d45c,
    515:0x64df6f0,538:0x64df4a0,563:0x949f1e,570:0x64c3c40,581:0x64df6b8,
    595:0x64df498,619:0x64df4a0,627:0x63f0a50}
assert fields.keys()==edges.keys() and len(mask)==92
def matches(body):
    return (all(x==y or i in mask for i,(x,y) in enumerate(zip(body,a,strict=True)))
            and all(d["dest"](body,va,k)==v for k,v in edges.items()))
assert matches(b)
for i in range(len(b)):
    assert not matches(b[:i]+bytes([b[i]^1])+b[i+1:])
for x in [a,b]:
    print(hashlib.sha256(x).hexdigest(),x.hex())
print("raw equal",sum(x==y for x,y in zip(a,b)),"masked",len(mask),"rejected",len(b))
def imports(file):
    result={}
    for line in subprocess.check_output(["readelf","-rW",file],text=True).splitlines():
        f=line.split()
        if len(f)>4 and f[2]=="R_X86_64_GLOB_DAT":
            result[int(f[0],16)]=f[4]
    return result
si,ti=imports(sys.argv[1]),imports("artifacts/node/115/hl-node")
slots={72:0x167fa70,193:0x141ca00,231:0x6355830,363:0x1680500,479:0x1688c00,
       515:0x1680500,538:0x635de30,581:0x1680e80,595:0x141e264,619:0x635de30}
s={}
for k,v in edges.items():
    f=fields[k]
    x=s[k]=d["dest"](a,src,k)
    print(k,*f,hex(x),hex(v))
    if k in slots:
        assert f[2]=="R_X86_64_GOTPCREL" and d["rel"][x]==int(f[3],16)
        assert d["target_rel"][v]==slots[k]
        print("relative",hex(d["rel"][x]),hex(slots[k]))
    elif k in (153,177,258):
        print(si[x],ti[v])
        assert f[2]=="R_X86_64_GOTPCREL" and si[x]==ti[v] and f[4]==si[x].split("@")[0]
    elif k==627:
        assert f[2]=="R_X86_64_PLT32" and f[4]=="_Unwind_Resume" and x==d["resume"]
    else:
        assert f[2]=="R_X86_64_PC32" and x==int(f[3],16)+int(f[5]+f[6],16)+4
assert d["rel"][s[72]]==d["pad"]
for k,n in [(350,2),(502,17),(563,18)]:
    assert read(s[k],n)==at(edges[k],n)
    print(k,at(edges[k],n))
def word(fn,addr):
    return struct.unpack("<i",fn(addr,4))[0]
for i in range(4):
    x=s[29]+word(read,s[29]+4*i)-src
    y=edges[29]+word(at,edges[29]+4*i)-va
    assert x==y and 0<=x<631
    print("tag",i,"offset",y)
for i in range(42):
    n=int.from_bytes(at(edges[285]+8*i,8),"little")
    assert 0<n<256 and read(s[285]+8*i,8)==n.to_bytes(8,"little")
    x=s[296]+word(read,s[296]+4*i)
    y=edges[296]+word(at,edges[296]+4*i)
    expected=read(x,n)
    msg=at(y,n)
    assert len(msg)==n and expected==msg
    for pos in range(n):
        assert expected != msg[:pos]+bytes([msg[pos]^1])+msg[pos+1:]
    print(i,n,hex(x),hex(y),msg)
assert read(s[570]+8,16)==at(edges[570]+8,16)
assert read(d["rel"][s[570]],84)==at(d["target_rel"][edges[570]],84)
print("panic",at(d["target_rel"][edges[570]],84),at(edges[570]+8,16).hex())
print("four tag dispatch entries and 42 messages checked")
