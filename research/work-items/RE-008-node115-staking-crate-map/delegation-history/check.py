import hashlib
import itertools
import json
from pathlib import Path
import re
import subprocess
import sys

elf, out = map(Path,sys.argv[1:])
def sha(b):
    return hashlib.sha256(b).hexdigest()

def run(*args):
    return subprocess.check_output(args,text=True)

image = elf.read_bytes()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(image) == digest
assert 'pc=0000000003c34fd0..0000000003c35a0e' in run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x2c68cdc:"ff158ef18703",0x2c77af7:"e8d43fffff",0x2c6bb75:"ff15f5c28703",
    0x3be6f6a:"4881c1d0070000",0x3be6f7c:"488d8e38ffffff",0x3be6f8d:"480f42c8",
    0x3c35130:"66c7009500",0x3c3513a:"498d7d48",0x3c3513e:"498bb580000000",
    0x3c35145:"e8061efbff",0x3c3514d:"0f842c010000",0x3c35284:"66c7009b00",
    0x3c35160:"4c8b30",0x3c35181:"4c89b42488000000",0x3c352c2:"4c89f1",
    0x3c35303:"48898c24e8000000",0x3c35330:"e8dbc15e00",0x3c35372:"e859055f00",
    0x3c3591f:"488b842488000000",0x3c35927:"48898424d8000000",0x3c35950:"e8ebc55e00",
    0x3c35988:"e8a3005f00",0x3c35990:"66c703a201",0x422155f:"488b4258",
    0x422156e:"4889842488000000",0x4221976:"4c8bb42488000000",0x422199d:"4d3b742410",
    0x42219ac:"480f42c3",0x42219c3:"4d89742410",0x42219c8:"49895c2408",
    0x4221fb5:"488b4248",0x4221fb9:"48898424b8000000",0x4222568:"488b8424b8000000",
    0x4222570:"483b4310",0x422257a:"4c897308"}.items()}
def offset(va):
    return va if va < 0x1419300 else va-4096

def matches(data):
    return all(data[offset(a):offset(a)+len(b)] == b for a,b in pins.items())

mutable = bytearray(image)
assert matches(mutable)
for addr in pins:
    mutable[offset(addr)] ^= 1
    assert not matches(mutable)
    mutable[offset(addr)] ^= 1

def tag(a):
    return int.from_bytes(pins[a][-2:],"little")

maximum=2**64-1
delay=int.from_bytes(pins[0x3be6f6a][-4:],"little")
lag=-int.from_bytes(pins[0x3be6f7c][-4:],"little",signed=True)
cases=list(itertools.product(range(2),range(32),[0,2008,2009,2010,2210,maximum],[0,1,2,255]))
data=run(out/"driver")
counts={}
for (_,mask,clock,raw),line in zip(cases,data.splitlines(),strict=True):
    cutoff=9 if clock<9+delay else max(9,clock-lag)
    key=max((k for i,k in enumerate([9,1809,1810,2011]) if mask&(1<<i) and k<=cutoff),default=None)
    status=tag(0x3c35130 if mask&16 else 0x3c35284 if key is None else 0x3c35990)
    delta=0 if status!=0x1a2 else (-15 if raw else 15)
    minimum=40 if not delta or key==9 else min(80,80+delta)
    expected=[status,80+delta,minimum,key if delta else 9,100-delta,0 if mask&16 else 80+delta]
    assert list(map(int,line.split()))==expected,(mask,clock,raw,line,expected)
    counts[status]=counts.get(status,0)+1
target = image[offset(0x3c34fd0):offset(0x3c35a0e)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    symbols = run("nm","-AS",lib)
    pattern = r"\S+DelegationState\S*delegate_or_undelegate_at\S+"
    for name,dependency in [("DelegationState::delegate_or_undelegate_at",None)]:
        [(member,size,symbol)] = re.findall(
            r":([^: ]+\.o):0+ ([0-9a-f]+) T ("+pattern+r")$",symbols,re.M)
        obj = out/(label+".o")
        obj.write_bytes(subprocess.check_output(["ar","p",lib,member]))
        section = ".text."+symbol
        code = subprocess.check_output(["objcopy","-O","binary","-j",section,obj,"/dev/stdout"])
        assert len(code) == int(size,16) != len(target)
        reloc = run("objdump","-r","-j",section,obj).strip()
        print(reloc)
        file = label+("-alloc" if dependency else "")+".hex"
        (out/file).write_text(code.hex()+"\n", encoding="utf-8")
        bodies.append(dict(label=name,address="0x3c34fd0",artifact_sha256=digest,
            file=file,start="0x3c34fd0",end="0x3c35a0e",source_offset=0,size=len(code),source_body_sha256=sha(code),relocations=reloc.splitlines()[4:],dependency=dependency,
            target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
            comparison_mode="extent-mismatch"))
assert [b["source_body_sha256"] for b in bodies[:1]] == [b["source_body_sha256"] for b in bodies[1:]]
report = dict(bodies=bodies,cases=len(cases),counts=counts,output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
