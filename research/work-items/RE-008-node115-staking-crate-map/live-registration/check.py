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
assert "pc=0000000004225b80..0000000004225c74" in run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x2c778a2:"48b8cccccccccccccc0c",0x2c778c2:"0f841c010000",0x2c778d2:"6641c704240c01",
    0x2c77967:"6641c704245401",0x2c7799b:"66ba4501",0x2c779c1:"ff1541058703",
    0x2c779d1:"66ba0b01",0x2c77a3c:"ff15ce048703",0x2c77ade:"0f846cffffff",
    0x2c77af1:"4c89f2",0x2c77af4:"4c89f1",0x2c77af7:"e8d43fffff",0x2c77b06:"0f8444ffffff",
    0x3c3d911:"e86a825e00",0x3c3d9d7:"c68424e801000000",0x4225b8f:"4883c610",
    0x4225b9d:"66b89700",0x4225bed:"31d2",0x4225bef:"31c9",0x4225c28:"0f57c0",
    0x4225c2b:"0f11442418",0x4225c3e:"66b8a201",0x2c6bb5c:"48c7042402000000",
    0x2c6bb64:"48c744240800000000",0x2c6bb75:"ff15f5c28703",0x2c6bb8b:"66c7030a01",0x2c77b99:"6641c704240a01",
    0x3c35145:"e8061efbff",0x3c35284:"66c7009b00",
    # 0x2c77b7e drops a failed self-delegation's record, 0x2c77b83 jumps back to the 0x1a2 write.
    0x2c77b7e:"e87dd30100",0x2c77b83:"e9c8feffff",0x2c77a50:"6641c70424a201"}.items()}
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

cap = int.from_bytes(pins[0x2c778a2][2:],"little")
maximum = 2**64-1
cases = list(itertools.product(range(128),[0,1,99,100,101,cap-1,cap,maximum],[0,1,2,102]))
data = run(out/"driver")
counts = {}
dropped_count = 0
for (m,n,pending),line in zip(cases,data.splitlines(),strict=True):
    balance = maximum if m&16 else 101
    requirement = 100 if m&2 else 0
    gates = [(n>=cap,0x2c77967)]
    if n or requirement:
        gates += [(m&8,0x2c778d2),(not m&1,0x2c77b99),(n<requirement,0x2c7799b),
                  (n>max(0,balance-pending),0x2c779d1)]
    gates += [(m&32,0x4225b9d),(True,0x4225c3e)]
    status = next(tag(va) for cond,va in gates if cond)
    # Missing history: 0x3c35284 writes 0x9b inside the delegation, which the owner drops,
    # so the action status stays 0x1a2 and nothing is delegated.
    dropped = bool(status == 0x1a2 and n and not m&4)
    inserted = int(status == 0x1a2)
    paid = n if status==0x1a2 and not dropped else 0
    active = [paid,0] if inserted else ([6,5] if m&32 else [42,42])
    expected = [status,inserted,inserted,0 if m&64 else inserted,*active,balance-paid,paid,paid,paid]
    assert list(map(int,line.split())) == expected,(m,n,pending,line,expected)
    counts[status] = counts.get(status,0)+1
    dropped_count += dropped
target = image[offset(0x4225b80):offset(0x4225c74)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    symbols = run("nm","-AS",lib)
    pattern = r"\S+DelegationState\S*insert_active_stake\S+"
    for name,dependency in [("DelegationState::insert_active_stake",None)]:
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
        bodies.append(dict(label=name,address="0x4225b80",artifact_sha256=digest,
            file=file,offset=0,size=len(code),source_sha256=sha(code),dependency=dependency,
            target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
            comparison_mode="extent-mismatch"))
assert [b["source_sha256"] for b in bodies[:1]] == [b["source_sha256"] for b in bodies[1:]]
report = dict(bodies=bodies,cases=len(cases),counts=counts,dropped_delegations=dropped_count,
              output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
