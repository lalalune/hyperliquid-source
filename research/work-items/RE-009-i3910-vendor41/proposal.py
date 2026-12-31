"""Proposed same-owner candidates and two unsigned-writer metadata ranges."""
from hashlib import sha256
from pathlib import Path
import json
import sys

from templates import HERE,SUBJECTS
HOME=Path("research/work-items/RE-009-i3910-vendor41")


def sha(data):
    return sha256(data).hexdigest()


def source(name,offset,n):
    body=(HERE/name).read_bytes()[offset:offset+n]
    if len(body)!=n:
        raise ValueError("short compiler evidence")
    return dict(path=str(HOME/name),encoding="binary",offset=offset,length=n,body_sha256=sha(body))


def rows(part="all"):
    if part not in ("all","code","data"):
        raise ValueError("usage: proposal.py [code|data]")
    prior=json.loads((HERE/"previous.json").read_bytes())
    result=json.loads((HERE/"comparison.json").read_bytes())
    if result["target_sha256"]!="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301":
        raise ValueError("wrong target")
    evidence=str(HOME/"comparison.json")
    code,data=[],[]
    cursor=0
    for i,(old,r) in enumerate(zip(prior,result["records"],strict=True)):
        pc=old["start"]
        n=old["end"]-pc
        src=source("placed.bin",cursor,n)
        if (old["component"],old["target"],old["dependency"],old["id"],pc,pc+n,
             old["target_body_sha256"],src["body_sha256"],cursor,n)!=(
             r["component"],"node115",r["dependency"],r["id"],r["start"],r["end"],
             r["target_body_sha256"],r["source_body_sha256"],r["source_offset"],r["source_length"]):
            raise ValueError("candidate identity")
        role=SUBJECTS[pc]
        if role!=r["role"] or old["component"]!=(
            "evm" if role in ("debug_a","debug_b","debug_c","reserve") else "foundation"):
            raise ValueError("owner")
        row=dict(old,source=src,prior_candidate=old,evidence=evidence,
            source_kind="Rust ET_REL body with independently predicted PC32, PLT32 and GOTPCREL fields",
            boundary_basis=f"Linux #115 whole function and FDE, {len(r['sites'])} LSDA sites, "
                           f"{r['placed_relocations']} placed fields and {r['surviving_relocations']} open.")
        if r["relocations"]:
            if (role!="any" or [f["offset"] for f in r["relocations"]]!=[452,1762]
                    or r["raw_equal"]!=n-8 or src["body_sha256"]==old["target_body_sha256"]):
                raise ValueError("unexplained differences")
            row["relocations"]=dict(path=evidence,pointer=["records",i,"relocations"])
        else:
            if src["body_sha256"]!=old["target_body_sha256"] or r["raw_equal"]!=n:
                raise ValueError("nonexact body")
            del row["relocations"]
        code.append(row)
        cursor+=n
        if role!="uint":
            continue
        for key,section,label,offset in (("index",".eh_frame_hdr","unwind index",0),
                                         ("fde",".eh_frame","frame descriptor",8)):
            m=r["metadata"][key]
            address,size=m["address"],m["data_size"]
            src=source("unwind.bin",offset,size)
            if m["conditional"] or src["body_sha256"]!=m["sha256"]:
                raise ValueError("unresolved metadata")
            data.append(dict(id=f"node115-vendor41-{key}-{address:x}",component=old["component"],
                dependency=old["dependency"],target="node115",section=section,address=address,size=size,
                source=src,label=f"MessagePack unsigned writer {label} ({address:#x})",
                source_kind="Rust compiler CFA bytecode and independently placed ELF unwind coordinates",
                boundary_basis="Complete unsigned writer, two flanking FDEs with one shared CIE and one "
                               "hidden index entry. No LSDA augmentation or dynamic slots.",
                target_body_sha256=src["body_sha256"],evidence=evidence,relocations=None))
    if (cursor!=7246 or [r["start"] for r in code]!=list(SUBJECTS)
          or [(r["address"],r["size"]) for r in data]!=[(0xc258cc,8),(0xe5e5d0,68)]):
        raise ValueError("scope")
    names=["comparison.json","prediction.json","previous.json","controls.json","objects.json",
           "frames.json","templates.json"]
    if part!="data":
        names.append("placed.bin")
    if part!="code":
        names.append("unwind.bin")
    return dict(windows=code if part!="data" else [],data_windows=data if part!="code" else [],
                evidence_sha256={str(HOME/f):sha((HERE/f).read_bytes()) for f in names})


if __name__=="__main__":
    json.dump(rows(*sys.argv[1:]),sys.stdout,indent=2, sort_keys=True)
    print()
