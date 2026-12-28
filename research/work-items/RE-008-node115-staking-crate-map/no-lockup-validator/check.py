import hashlib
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
frames=run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x3c381d1:"48c744246002000000",0x3c381da:"c644246801",0x3c381ea:"488d542460",
    0x3c381ef:"ff157bfc8a02",0x3c381ff:"0f847bf9ffff",0x3c38279:"e902f9ffff",
    0x3c35028:"488b4208",0x3c3502c:"4889442440",0x3c35130:"66c7009500",
    0x3c35168:"4983fc02",0x3c3517c:"f644244001",0x3c35189:"0f8503030000",
    0x3c3518f:"498b9dd0000000",0x3c35284:"66c7009b00",0x3c35487:"41807e5001",
    0x3c3548c:"0f8440010000",0x3c35492:"498b9d88020000",0x3c354b6:"0f846ffcffff",
    0x3c35563:"0f82c2fbffff",0x3c3558e:"0f8597fbffff",0x3c3559b:"0f838afbffff",
    0x3c355cb:"41807f1800",0x3c355d0:"740f",0x3c355d7:"66c7000c01",
    0x3c35862:"493b8508030000",0x3c3586f:"41c644241801",
    0x3c35950:"e8ebc55e00",0x4221f8c:"66b80b01",0x3c35990:"66c703a201"}.items()}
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

def edge(a):
    return a+len(pins[a])+int.from_bytes(pins[a][-4:],"little",signed=True)

assert edge(0x3c381ef)==0x64e7e70
assert edge(0x3c35189)==0x3c35492
assert edge(0x3c3548c)==0x3c355d2
assert all(edge(a)==0x3c3512b for a in (0x3c354b6,0x3c35563,0x3c3558e,0x3c3559b))
assert edge(0x3c381ff)==edge(0x3c38279)==0x3c37b80
before=Path(__file__).with_name("before.tsv").read_text(encoding="utf-8")
data=run(out/"driver")
(out/"after.tsv").write_text(data, encoding="utf-8")
changed=[]
counts={}
for m,(old,new) in enumerate(zip(before.splitlines(),data.splitlines(),strict=True)):
    bypass=bool(m&32)
    gates=[(not m&1,0x3c35130),(not m&2,0x3c35284),
           (not bypass and m&4 and m&8,0x3c355d7),(not m&4,0x3c35130),
           (m&16,0x3c355d7),(m&64,0x4221f8c),(True,0x3c35990)]
    status=next(tag(a) for cond,a in gates if cond)
    ok=status==0x1a2
    expected=[status,0 if ok else 10,10 if ok else 0,(1 if bypass else 2) if ok else 0]
    assert list(map(int,new.split()))==expected,(m,new,expected)
    counts[status]=counts.get(status,0)+1
    if old!=new:
        changed.append(m)
assert changed==[m for m in range(256) if m&35==35 and (not m&4 or m&16)]
bodies=[]
for name,start,end in [("handle_token_delegate_at",0x2c68bb0,0x2c68e80),
                       ("delegate_or_undelegate_at",0x3c34fd0,0x3c35a0e)]:
    assert f"pc={start:016x}..{end:016x}" in frames
    target=image[offset(start):offset(end)]
    for label in ("first","repeat"):
        lib=out/label/"release/libnode115_staking.rlib"
        [(member,size,symbol)]=re.findall(r":([^: ]+\.o):0+ ([0-9a-f]+) T (\S+DelegationState\d+"+name+r"17h\w+)$",run("nm","-AS",lib),re.M)
        obj=out/(label+".o")
        obj.write_bytes(subprocess.check_output(["ar","p",lib,member]))
        section=".text."+symbol
        code=subprocess.check_output(["objcopy","-O","binary","-j",section,obj,"/dev/stdout"])
        assert len(code)==int(size,16)!=len(target)
        reloc=run("objdump","-r","-j",section,obj).strip().splitlines()[4:]
        if label=="first":
            (out/(name+".hex")).write_text(code.hex()+"\n", encoding="utf-8")
            bodies.append(dict(start=hex(start),end=hex(end),file=name+".hex",source_offset=0,
                source_size=len(code),source_body_sha256=sha(code),target_body_sha256=sha(target),
                target_size=len(target),relocations=reloc,comparison_mode="extent-mismatch"))
        else:
            assert sha(code)==bodies[-1]["source_body_sha256"] and reloc==bodies[-1]["relocations"]
report=dict(artifact_sha256=digest,builds=2,bodies=bodies,cases=sum(counts.values()),counts=counts,
            corrected=changed,controls=len(pins),output_sha256=sha(data.encode()))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(counts,len(changed),len(pins))
