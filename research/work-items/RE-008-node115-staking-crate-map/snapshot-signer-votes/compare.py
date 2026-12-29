"""Compare the whole local symbol with the #115 FDE, without masks."""
from hashlib import sha256
from pathlib import Path
from subprocess import check_output
import json
import sys

def run(*args):
    return check_output(args, text=True)

def section(obj, name):
    row, = [s.split() for s in run("objdump","-h",obj).splitlines()
            if len(s.split()) > 5 and s.split()[1] == name]
    return tuple(int(row[i],16) for i in (2,3,5))

def digest(b):
    return sha256(b).hexdigest()

elf, out, *objects = map(Path, sys.argv[1:])
start,end = 0x3d99000,0x3d99138
fde = f"pc={start:016x}..{end:016x}"
assert fde in run("readelf","-wf",elf)
data = elf.read_bytes()
assert digest(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
length,va,file = section(elf,".text")
assert va <= start < end <= va+length
offset = file+start-va
target = data[offset:offset+end-start]
src = Path("src/node115-staking/src/validator_lifecycle.rs")
report = dict(component="staking",label="keep_last_signer_weight",
              dependency="alloc::vec::Vec::dedup_by with local signer comparison and swap",
              target_sha256=digest(data),va=hex(start),file_offset=hex(offset),
              size=len(target),target_body_sha256=digest(target),source=str(src),
              source_sha256=digest(src.read_bytes()),masks=[],builds=[])
for mode,obj in zip(["unwind","abort","abort_repeat"],objects,strict=True):
    symbol, = [line.split() for line in run("nm","-S",obj).splitlines()
               if "keep_last_signer_weight" in line]
    pos,size,kind,name = symbol
    sec = ".text."+name
    length,va,file = section(obj,sec)
    assert int(pos,16) == va == 0 and length == int(size,16) == len(target)
    body = obj.read_bytes()[file:file+length]
    reloc = run("objdump","-r",obj)
    assert f"RELOCATION RECORDS FOR [{sec}]" not in reloc
    caller, = [part for part in reloc.split("RELOCATION RECORDS FOR ")
               if "R_X86_64_PLT32" in part and sec in part and "signer_weights" in part.splitlines()[0]]
    edge, = [line for line in caller.splitlines() if sec in line]
    diffs = [i for i,(a,b) in enumerate(zip(body,target,strict=True)) if a!=b]
    report["builds"].append(dict(panic=mode,symbol=name,section=sec,offset=0,
        object_offset=hex(file),size=length,raw_equal=body==target,
        equal_bytes=length-len(diffs),differing_offsets=diffs,sha256=digest(body),
        caller=caller.splitlines()[0],relocation=edge,body_relocations=[]))
    print(mode,length,len(diffs),digest(body))
    (out/(mode+".hex")).write_text(body.hex()+"\n", encoding="utf-8")
    if mode!="unwind":
        assert body==target
        for i in range(length):
            bad=bytearray(body)
            bad[i]^=1
            assert bad!=target
        print("rejected byte changes",length)
(out/"comparison.json").write_text(json.dumps(report,indent=2)+"\n", encoding="utf-8")
