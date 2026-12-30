"""Offline CSigner branch oracle and complete release symbol comparison."""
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
rel = run("readelf","-rW",elf)
for slot, addr in [(0x64e7738,0x3c3b2b0),(0x64e7740,0x3c3c260),(0x64e8d08,0x4224b30)]:
    assert re.search(f"^{slot:016x} +0*8 R_X86_64_RELATIVE +{addr:x}$",rel,re.M)
assert "pc=0000000003c3b2b0..0000000003c3b783" in run("readelf","-wf",elf)
pins = {0x7b9fc9:b"allowed_validators",0x7b9fdb:b"allow_all_validators"}
pins.update({k:bytes.fromhex(v) for k,v in {
    0x2b70991:"ff15a16d9703",0x2b70999:"7438",0x2b709c0:"ff157a6d9703",
    0x2b709d3:"66c743109900",0x3c3b2c8:"80bf5c03000000",0x3c3b2ea:"490f44d6",
    0x3c3b302:"ff1500da8a02",0x3c3b3b5:"498b86d8020000",0x3c3b4d6:"4983c758",
    0x3c3b5d6:"0f94c3",0x3c3b6b4:"8b441964",0x3c3b6c3:"0f10441954",
    0x3c3b709:"b301",0x3c3b70d:"31db",0x3c3b74f:"31db",0x3c3c55d:"e8eea9faff",
    0x3c3c565:"0f8464060000",0x3c3c56e:"0f845b060000",0x3c3c585:"ff157dc78a02",
    0x3c3cbd4:"6641c707a201",0x4224d17:"41807d0000",0x4224d1c:"48c7c1ffffffff",
    0x4224d23:"7404",0x4224d25:"498b4d08"}.items()})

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
ok = int.from_bytes(pins[0x3c3cbd4][-2:],"little")
denied = int.from_bytes(pins[0x2b709d3][-2:],"little")

def oracle(mode,allow,clock,limit,live,amount,voter,arm):
    # clock values span just before activation, equality and an empty successor.
    ordered = [(11,amount),(12,1)] if amount else [(12,1),(11,0)]
    historical = ordered[:limit] if clock == 1 else []
    membership = historical if clock else [(12,5),(11,1)][:live]
    if mode:
        admitted = voter in dict(membership)
    else:
        admitted = any(voter == 11+i and allow & (1<<i) for i in range(2))
    if not admitted:
        return denied,int(arm==0),0,0,0
    if arm == 0:
        return ok,0,1,0,0
    if arm == 1:
        return ok,1,0,0,0
    if voter not in dict(historical):
        return ok,0,0,0,0
    total = sum(w for _,w in historical)
    weights = {k:1000*w//total for k,w in historical}
    crosses = weights[voter]*3 > sum(weights.values())*2
    return ok,0,0,int(not crosses),int(crosses)

cases = list(itertools.product(range(2),range(4),range(3),range(4),range(4),
                               [0,1,2,5],[1,11,12,21],range(3)))
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases)
data = subprocess.check_output([out/"driver"],input=inputs,text=True)
assert len(data.splitlines()) == len(cases)
counts = {}
for c,line in zip(cases,data.splitlines()):
    result = tuple(map(int,line.split()))
    assert result == oracle(*c), (c,result,oracle(*c))
    counts[line] = counts.get(line,0)+1
print(len(cases), counts)
target = image[offset(0x3c3b2b0):offset(0x3c3b783)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    member, size, symbol = re.findall(r":([^: ]+\.o):0+ ([0-9a-f]+) T (\S+StakingView15contains_signer\S+)$",
        run("nm","-AS",lib),re.M)[0]
    obj = out/(label+".o")
    obj.write_bytes(subprocess.check_output(["ar","p",lib,member]))
    section = ".text."+symbol
    code = subprocess.check_output(["objcopy","-O","binary","-j",section,obj,"/dev/stdout"])
    assert len(code) == int(size,16) != len(target)
    print(run("objdump","-r","-j",section,obj).strip())
    (out/(label+".hex")).write_text(code.hex()+"\n", encoding="utf-8")
    bodies.append(dict(label="StakingView::contains_signer",address="0x3c3b2b0",artifact_sha256=digest,
        file=label+".hex",offset=0,size=len(code),source_sha256=sha(code),dependency=None,
        target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
        comparison_mode="extent-mismatch"))
assert bodies[0]["source_sha256"] == bodies[1]["source_sha256"]
report = dict(bodies=bodies,actions=len(cases),counts=counts,output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
