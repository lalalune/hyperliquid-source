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
assert "pc=0000000003ce5780..0000000003ce5a1c" in run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x3c3d62a:"488b9810010000",0x3c3da92:"7554",0x3c3dacd:"48837b2000",
    0x3c3dad2:"7414",0x3c3dadc:"6641c704244401",0x3c3daed:"4c8db0d0000000",
    0x3c3dd1e:"6641c704249500",0x3c3df02:"410f1044243c",0x3c3df3d:"488d7010",
    0x3c3df4e:"e82d780a00",0x3c3e2b9:"e8923d9200",0x3c3e5ab:"4c8dbb88020000",
    0x3c3e5d7:"e8b43b9200",0x3c3e77b:"e82084ffff",0x3c3e788:"6641c70424a201",
    0x3ce59b4:"49ffcc"}.items()}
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

cases = list(itertools.product(range(64),[None,0,1,1<<63,2**64-1],[0,1,2**64-1]))
data = run(out/"driver")
counts = {}
for (m,total,tail),line in zip(cases,data.splitlines(),strict=True):
    status = tag(0x3c3dadc) if total else tag(0x3c3e788 if m&1 else 0x3c3dd1e)
    post = [0,0,0,0,1,1,tail] if status==0x1a2 else [int(bool(m&b)) for b in (1,4,8,16)]+[0,0,42]
    assert list(map(int,line.split())) == [status,*post],(m,total,tail,line)
    counts[status] = counts.get(status,0)+1
target = image[offset(0x3ce5780):offset(0x3ce5a1c)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    symbols = run("nm","-AS",lib)
    pattern = r"\S+DelegationState\S*remove_active_stake\S+"
    for name,dependency in [("DelegationState::remove_active_stake",None), ("BTreeMap::remove", "rust-alloc")]:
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
            [helper] = re.findall(r"R_X86_64_PLT32 +(_ZN5alloc\S+6remove\S+)-0x0*4$",reloc,re.M)
            pattern = re.escape(helper)
        file = label+("-alloc" if dependency else "")+".hex"
        (out/file).write_text(code.hex()+"\n", encoding="utf-8")
        bodies.append(dict(label=name,address="0x3ce5780",artifact_sha256=digest,
            file=file,offset=0,size=len(code),source_sha256=sha(code),dependency=dependency,
            target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
            comparison_mode="extent-mismatch"))
assert [b["source_sha256"] for b in bodies[:2]] == [b["source_sha256"] for b in bodies[2:]]
report = dict(bodies=bodies,cases=len(cases),counts=counts,output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
