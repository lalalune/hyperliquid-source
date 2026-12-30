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
assert "pc=0000000003d6c410..0000000003d6c78d" in run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x3c36cfa:"488b00",0x3c36e72:"48c7042400000000",0x3c373a6:"498907",
    0x3c3fb42:"0f8432010000",0x3c3fc3b:"743d",0x3c3fc5f:"498b4e70",
    0x3c3fc63:"480308",0x3c3fc66:"48c7c0ffffffff",0x3c3fc6d:"480f43c1",
    0x3c3fc75:"4939c4",0x3c3fc78:"720b",0x3c3fc80:"e83bbd5c00",
    0x3c3fc89:"498bb680000000",0x3c3fc90:"e8bb72faff",0x3c3fc98:"0f846f050000",
    0x3c3fdad:"e85ec61200",0x3d6c4a4:"483b0a",0x3d6c4a7:"777e",
    0x3d6c4f5:"4c3b4018",0x3d6c4f9:"772c",0x3d6c67b:"4c3b4018",0x3d6c67f:"7735",
    0x3d6c649:"483b0a",0x3d6c64c:"7768",0x3c3fe0b:"498d8680010000",
    0x3c3fe93:"e8f829ccff",0x3c3ff94:"48ffcb",0x3c40180:"e86b37ccff"}.items()}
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

maximum = 2**64-1
def oracle(tree,last,interval,cap,round_,clock):
    rows = {1:0,last:0} if last else {}
    if not rows or round_ >= min(maximum,last+interval):
        rows[round_] = 7
        while len(rows)>cap:
            del rows[min(rows)]
    cutoff = clock-200 if clock>=2001 else 1
    key = max((k for k in rows if k<=cutoff),default=0)
    stamps = [0,1,1800,1801,1802,maximum-1,maximum]
    mask = sum(1<<i for i,k in enumerate(stamps) if k>=key)
    return str(mask)+"".join(f" {k}/{rows[k]}" for k in sorted(rows))

cases=list(itertools.product(range(2),[0,1800,1801,maximum-1,maximum],
    [0,1,2,maximum],range(4),[0,1,1800,1801,1802,maximum-1,maximum],
    [0,2000,2001,2002,maximum]))
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases)
data = subprocess.check_output([out/"driver"],input=inputs,text=True)
assert len(data.splitlines()) == len(cases)
counts = {}
for c,line in zip(cases,data.splitlines()):
    assert line == oracle(*c), (c,line,oracle(*c))
    mask = line.split()[0]
    counts[mask] = counts.get(mask,0)+1
target = image[offset(0x3d6c410):offset(0x3d6c78d)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    symbols = run("nm","-AS",lib)
    pattern = r"\S+ValidatorLifecycleState\S*15expired_signers\S+"
    for name,dependency in [("ValidatorLifecycleState::expired_signers",None),
                            ("expired_signers::SpecFromIterNested::from_iter","alloc")]:
        [(member,size,symbol)] = re.findall(
            r":([^: ]+\.o):0+ ([0-9a-f]+) T ("+pattern+r")$",symbols,re.M)
        obj = out/(label+".o")
        obj.write_bytes(subprocess.check_output(["ar","p",lib,member]))
        section = ".text."+symbol
        code = subprocess.check_output(["objcopy","-O","binary","-j",section,obj,"/dev/stdout"])
        assert len(code) == int(size,16) != len(target)
        reloc = run("objdump","-r","-j",section,obj).strip()
        print(reloc)
        if dependency is None:
            [helper] = re.findall(r"R_X86_64_PLT32 +(.+SpecFromIterNested.+from_iter\S+)-0x0*4$",reloc,re.M)
            pattern = re.escape(helper)
        file = label+("-alloc" if dependency else "")+".hex"
        (out/file).write_text(code.hex()+"\n", encoding="utf-8")
        bodies.append(dict(label=name,address="0x3d6c410",artifact_sha256=digest,
            file=file,offset=0,size=len(code),source_sha256=sha(code),dependency=dependency,
            target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
            comparison_mode="extent-mismatch"))
assert [b["source_sha256"] for b in bodies[:2]] == [b["source_sha256"] for b in bodies[2:]]
report = dict(bodies=bodies,cases=len(cases),counts=counts,output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
