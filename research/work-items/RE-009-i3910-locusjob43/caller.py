"""Supplemental caller test. Hold all 17 parent fields and all three callback fields out."""
import argparse
import bisect
import json
from pathlib import Path
import re
import struct
import sys

from predict import (View, read_models, graph, pick, PARENT, CB, SUBJECTS, EXCLUDE, NODE,
                     image, check, dump, sha, HERE, WORK)
sys.path.insert(0,"tools")
import unwind_compare_115 as u

MIRROR=0x57c3b30
MIRROR_CODE=WORK/"RE-009-i3910-b-root-dispatch/rebuilt.hex"


def shape(data, offsets):
    b=bytearray(data)
    for k in offsets:
        b[k:k+4]=bytes(4)
    return bytes(b)


def test_fixed(fill):
    profiles=read_models()
    roles,g=graph(profiles)
    root=pick(profiles["fields"],1314)
    callback=roles["callback"]
    peer=bytes.fromhex(MIRROR_CODE.read_text())[:137]
    expected={PARENT:(bytes.fromhex(root["body"]),[f["offset"] for f in root["fields"]]),
              CB:(bytes.fromhex(callback["body"]),[37,59,132]),
              MIRROR:(shape(peer,[34,56,125]),[34,56,125])}
    target=u.load_target()
    check(u.SHA256==NODE,"target")
    # A separate test to the eight-function forecast. Only the two fixed shapes are exposed.
    memory=bytearray(target.data)
    for a in (*EXCLUDE,MIRROR):
        start=target._offset(".text",a)
        n=target.fdes[a]["end"]-a
        if a in expected:
            check(n==len(expected[a][0]), "extent")
            for k in expected[a][1]:
                memory[start+k:start+k+4]=bytes([fill])*4
        else:
            memory[start:start+n]=bytes([fill])*n
    target.data=bytes(memory)
    tests=[]
    for a,(code,offsets) in expected.items():
        same=[s for s,f in target.fdes.items() if f["end"]-s==len(code)]
        hits=[s for s in same if shape(target.body(s,len(code)),offsets)==code]
        check(hits==[a] and not (set(same) & (set(EXCLUDE)-{PARENT,CB})),"unique fixed shape")
        tests.append(dict(start=a,size=len(code),count=len(same),hits=hits,excluded=offsets,
                          fixed_bytes=len(code)-4*len(offsets),compiler_shape_sha256=sha(code)))
    check(len(expected[PARENT][1])==17 and expected[PARENT][1][-1]==1302,"17 withheld")
    slot59=pick(profiles["fields"],206)
    lengths=[]
    for o,k,want in [(root,1296,16),(slot59,176,59)]:
        code=bytes.fromhex(o["body"])
        check(code[k:k+5]==b"\xba"+struct.pack("<I",want),"producer arity in EDX")
        lengths.append(dict(root=o["symbols"][0],at=k,edx=want,
                            call=o["fields"][-1]["offset"],symbol=o["fields"][-1]["symbol"]))
    check(lengths[0]["symbol"]==lengths[1]["symbol"]==g["loci"][0],"arity control")
    return dict(fixed=tests,arity=lengths)


def census(fill):
    v=View(fill)
    base=v.base[".text"]
    data=v.parts[".text"]
    # Report even unaligned opcode hits as an upper bound for this direct/RIP census.
    found={CB:[],MIRROR:[]}
    pattern=rb"(?=[\xe8\xe9]|\xff[\x15\x25]|[\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d])"
    for m in re.finditer(pattern,data):
        off=m.start()
        field=off+(1 if data[off] in (0xe8,0xe9) else 2)
        if field+4>len(data):
            continue
        dst=base+field+4+image.word(data,field)
        if dst not in found:
            continue
        owner=v.ordered[bisect.bisect_right(v.ordered,base+off)-1]
        found[dst].append(dict(owner=owner, field=base+field,
                               decoded=(owner in v.sizes and v.refs(owner).get(base+field-owner)==dst)))
    check(not found[CB] and len(found[MIRROR])==1 and found[MIRROR][0]["decoded"] and
          found[MIRROR][0]["owner"]==0x54423c0,"reference control")
    datarefs={a:sorted(k for k,t in v.dyn.items() if t==a) for a in (PARENT,CB,MIRROR)}
    check(not datarefs[CB] and not datarefs[MIRROR],"dynamic references")
    tables=[p-24 for p in datarefs[PARENT]]
    for p in tables:
        check(v.at(p,40,".data.rel.ro")==struct.pack("<5Q",0,128,8,0,0) and
              v.dyn[p+32]==0x3d29f50,"Locus receiver")
    check(len(tables)==2,"two entry tables")
    return dict(raw=found,datarefs=datarefs,tables=tables,excluded=EXCLUDE)


def replay():
    def trial(fill):
        return dump(dict(node=NODE, **test_fixed(fill), outside=census(fill)))
    data=trial(0)
    check(data==trial(0xcc),"caller exclusions")
    return data


if __name__=="__main__":
    ap=argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    ap.add_argument("--export",type=Path)
    args=ap.parse_args()
    result=replay()
    if args.export:
        (args.export/"caller.json").write_bytes(result)
    else:
        check((HERE/"caller.json").read_bytes()==result,"caller.json")
    for t in json.loads(result)["fixed"]:
        print(hex(t["start"]), t["fixed_bytes"], "fixed bytes, 1 of",t["count"],"same size")
    print("Arity 16 and 59 can share the callback symbol")
    print("caller.json",sha(result))

