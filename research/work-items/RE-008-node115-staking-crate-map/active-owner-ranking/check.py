"""Static #115 key ordering and complete Rust insert_tail symbol comparison."""
import hashlib
import itertools
import json
from pathlib import Path
import subprocess
import sys

def run(*args):
    return subprocess.check_output(args,text=True)

def sha(data):
    return hashlib.sha256(data).hexdigest()

elf,driver,out,*objs=map(Path,sys.argv[1:])
image=elf.read_bytes()
assert sha(image)=="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert "pc=0000000004362d10..00000000043632a3" in run("readelf","-wf",elf)
assert "00000000064e9100  0000000000000008 R_X86_64_RELATIVE                         36ea3e0" in run("readelf","-rW",elf)
pins={0x4225a16:"480f42c3",0x3d70aa2:"488d5018",0x3d70ad5:"488b1a",0x3d70c91:"488b2a",
      0x4224c9b:"e8b0bdb4ff",0x4225774:"4883fb15",0x422579d:"e86ed51300",
      0x4362e09:"31ff",0x4362f11:"31c9",0x4362f41:"4080f701",0x4362f45:"4020f9",
      0x4362f4a:"4c3b4c2428",0x4362f4f:"0f92c1",0x4362f54:"ba14000000",
      0x4362f74:"0f89fc020000",0x4363235:"0f92c2",0x4362fd7:"0f897c020000",
      0x4225852:"ff15a8382c02",0x36ea487:"e8e4277300",0x3e1d112:"80f101",
      0x3e1d115:"20c8",0x3e1d121:"0f92c0",0x3e1d150:"0f882e030000"}
raw={k:image[k-4096:k-4096+len(h)//2] for k,h in pins.items()}
def valid(data):
    return all(data[k].hex()==v for k,v in pins.items())
assert valid(raw)
for k,b in raw.items():
    assert not valid({**raw,k:bytes([b[0]^1])+b[1:]})

def before(a,b):
    # DIL and CL are cleared on protected tree hits.
    if a[2]!=b[2]:
        return (a[2]^raw[0x4362f41][-1]) & b[2]
    if b[1]!=a[1]:
        return b[1]<a[1]
    return a[0]<b[0]

def reference(n,seed,limit):
    rows=[]
    for i in range(n):
        k=seed+17*i
        w=[0,1,2,2**63,2**64-1][(k^(k>>3))%5]
        row=(i,w,int(k%7!=0))
        j=len(rows)
        while j and before(row,rows[j-1]):
            j-=1
        rows.insert(j,row)
    accepted=[(i,w) for i,w,_ in rows if (seed+17*i)%11]
    return [f"{i}={w}" for i,w in sorted(accepted[:limit])]

cases=itertools.product([0,1,2,3,19,20,21,22,64,65,129],range(256),[0,1,2,7,20,21,None])
results=run(driver).splitlines()
for case,output in zip(cases,results,strict=True):
    assert reference(*case)==output.split(),case
print("vectors",len(results),"corruptions rejected",len(raw))

src=Path("src/node115-staking/src/snapshot/rank.rs")
va=0x4362d10
offset=va-4096
target=image[offset:0x43632a3-4096]
report=dict(target_sha256=sha(image),component="staking",dependency="rust-core",
    label="insert_tail with protected owner ranking",va=hex(va),file_offset=hex(offset),
    size=len(target),target_body_sha256=sha(target),source=str(src),source_sha256=sha(src.read_bytes()),
    masks=[],builds=[])
for mode,obj in zip(["off","thin","thin_repeat"],objs,strict=True):
    pos,size,_,symbol=next(x.split() for x in run("nm","-S",obj).splitlines() if "insert_tail" in x)
    sec=".text."+symbol
    row,=[r.split() for r in run("objdump","-h",obj).splitlines() if sec in r]
    at=int(row[5],16)
    assert int(pos,16)==0 and int(row[2],16)==int(size,16)
    body=obj.read_bytes()[at:at+int(size,16)]
    rel=run("objdump","-r",obj).split("RELOCATION RECORDS FOR ")
    block,=[r for r in rel if r.startswith("["+sec+"]")]
    caller,=[r for r in rel if "rank_owners" in r.splitlines()[0] and sec in r]
    assert len(body)!=len(target)
    report["builds"].append(dict(lto=mode,section=sec,offset=0,object_offset=hex(at),
        size=len(body),sha256=sha(body),raw_equal=False,comparison_mode="extent-mismatch",
        relocations=block.strip().splitlines(),caller=caller.strip().splitlines()))
    print(mode,len(body),len(target),sha(body),"extent-mismatch")
    (out/(mode+".hex")).write_text(body.hex()+"\n", encoding="utf-8")
assert (out/"thin.hex").read_bytes()==(out/"thin_repeat.hex").read_bytes()
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
