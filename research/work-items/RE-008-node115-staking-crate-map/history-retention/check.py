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
assert "pc=000000000420b9c0..000000000420bb9c" in run("readelf","-wf",elf)
pins={a:bytes.fromhex(b) for a,b in {
    0x420b9d4:"0f1007",0x420baaa:"4c8d7b48",0x420baff:"e80cffacff",
    0x420bb15:"488b4360",0x420bb19:"483b4378",0x420bb1d:"7637",
    0x420bb38:"761c",0x420bb40:"e85bfaadff",0x420bb54:"ebda",
    0x3cdba45:"4883f820",0x3cdba49:"0f92c2",0x3cdbb24:"0f95c1",
    0x3cdbb2b:"4883fe40",0x3cdbb2f:"400f93c7",0x3ceb6c1:"48ffc8",
    0x3ceb714:"4883f820",0x3ceb718:"0f92c2"}.items()}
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

def oracle(tree,n,key,cap,limit):
    keys = set(range(0,2*n,2))
    large = (tree and n >= pins[0x3cdba45][-1]) or (
        key not in keys and n >= pins[0x3cdbb2b][-1])
    keys.add(key)
    retained = sorted(keys,reverse=True)[:cap]
    tag = "T" if large and len(retained) >= pins[0x3ceb714][-1] else "R"
    marker = "None" if limit==3 else f"Some({limit})"
    return tag+" 19"+"".join(f" {k}"+(f"/{marker}/{key}/{2**64-1}" if k==key else "")
                              for k in reversed(retained))

cases = list(itertools.product(range(2),[0,1,2,30,31,32,33,63,64,65,81],
    [0,1,28,61,126,2**64-1],[0,1,30,31,32,33,63,64,65,100],range(4)))
inputs = "".join(" ".join(map(str,c))+"\n" for c in cases)
data = subprocess.check_output([out/"driver"],input=inputs,text=True)
assert len(data.splitlines()) == len(cases)
counts = {}
for c,line in zip(cases,data.splitlines()):
    assert line == oracle(*c), (c,line,oracle(*c))
    counts[line[0]] = counts.get(line[0],0)+1
target = image[offset(0x420b9c0):offset(0x420bb9c)]
bodies = []
for label in ["first","repeat"]:
    lib = out/label/"release/libnode115_staking.rlib"
    member, size, symbol = re.findall(r":([^: ]+\.o):0+ ([0-9a-f]+) T (\S+StakeHistory.*7capture\S+)$",
        run("nm","-AS",lib),re.M)[0]
    obj = out/(label+".o")
    obj.write_bytes(subprocess.check_output(["ar","p",lib,member]))
    section = ".text."+symbol
    code = subprocess.check_output(["objcopy","-O","binary","-j",section,obj,"/dev/stdout"])
    assert len(code) == int(size,16) != len(target)
    print(run("objdump","-r","-j",section,obj).strip())
    (out/(label+".hex")).write_text(code.hex()+"\n", encoding="utf-8")
    bodies.append(dict(label="StakeHistory::capture",address="0x420b9c0",artifact_sha256=digest,
        file=label+".hex",offset=0,size=len(code),source_sha256=sha(code),dependency=None,
        target_size=len(target),target_body_sha256=sha(target),raw_equal=code==target,
        comparison_mode="extent-mismatch"))
assert bodies[0]["source_sha256"] == bodies[1]["source_sha256"]
report = dict(bodies=bodies,cases=len(cases),counts=counts,output_sha256=sha(data.encode()),controls=len(pins))
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
print(report)
