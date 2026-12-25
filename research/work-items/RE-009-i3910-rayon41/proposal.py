"""Conservative registration candidates. Never writes a shared registry."""
import json
from pathlib import Path
import sys
from compare import ADD,load,store,relocations,compare
from compiler import P,require
from outside import DIGEST,sha

HOME=Path("research/work-items/RE-009-i3910-rayon41")
LABEL={"join":"join_context for zip and try_for_each",
       "cold_job":"in_worker_cold StackJob with LockLatch",
       "cross_job":"in_worker_cross StackJob with SpinLatch",
       "right":"right StackJob for zip and try_for_each"}
META={"index":"search row","fde":"frame description entry","lsda":"exception table"}


def path(name):
    return str(HOME/name)


def src(file,offset,n):
    b=(P/file).read_bytes()[offset:offset+n]
    require(len(b)==n,"short source")
    return dict(path=path(file),offset=offset,length=n,encoding="binary",body_sha256=sha(b))


def conservative():
    rows=[]
    nodes=load("objects.json")
    evidence=load("comparison.json")
    require(evidence["target_sha256"]==DIGEST,"wrong comparison")
    payload=bytearray()
    for i,r in enumerate(evidence["records"]):
        if i>=len(ADD):
            require(not r["code_proposal"],"extra candidate")
            continue
        key=r["role"]
        require(key==ADD[i] and r["code_proposal"],"code proposal set")
        obj=nodes[key]
        original=bytes.fromhex(obj["body"])
        offset=r["source_offset"]
        n=len(original)
        fully=(P/"placed.bin").read_bytes()[offset:offset+n]
        require(sha(fully)==r["source_body_sha256"]==r["target_body_sha256"] and
                n==r["end"]-r["start"] and offset==len(payload),"placement integrity")
        # Deliberately keep the two local cleanup fields at the genuine ELF
        # compiler zeros. Their common-byte shapes do not prove identity.
        unresolved=[f for f in relocations(obj) if f["offset"] in r["cleanup_copy_condition"]]
        require([f["offset"] for f in unresolved]==([1230,1254] if key=="join" else []),
                "conditional operand inventory")
        b=bytearray(fully)
        for f in unresolved:
            o=f["offset"]
            require(f["kind"]==4 and original[o:o+4]==bytes(4),"PLT32")
            b[o:o+4]=original[o:o+4]
        check=compare(b,fully,unresolved)
        require(check["relocation_qualified"] and check["relocation_bytes"]==4*len(unresolved),
                "overbroad code proposal")
        rows.append(dict(role=key,start=r["start"],end=r["end"],source_offset=offset,
                         source_body_sha256=sha(b),target_body_sha256=r["target_body_sha256"],
                         relocations=unresolved,comparison=check))
        payload+=b
    store("code.bin",payload)
    store("candidates.json",dict(target_sha256=DIGEST,records=rows))
    print(len(payload),"candidate bytes",sum(r["comparison"]["raw_equal_bytes"] for r in rows),
          "raw",sum(r["comparison"]["relocation_bytes"] for r in rows),"masked")


def proposals(part="all"):
    require(part in ("code","data","all"),"usage proposal.py [code|data]")
    cols,items=[],[]
    info=load("candidates.json")
    table=load("comparison.json")
    require(info["target_sha256"]==table["target_sha256"]==DIGEST,"target")
    for i,(raw,r) in enumerate(zip(table["records"][:4],info["records"],strict=True)):
        key=r["role"]
        require(key==ADD[i] and key==raw["role"] and raw["code_proposal"],"role")
        pc=r["start"]
        n=r["end"]-pc
        common=dict(component="foundation",dependency="vendored-crates",target="node115",
                    evidence=path("comparison.json"))
        source=src("code.bin",r["source_offset"],n)
        require(source["body_sha256"]==r["source_body_sha256"] and
                r["target_body_sha256"]==raw["target_body_sha256"],"source mismatch")
        label=f"rayon-core 1.12.1 {LABEL[key]} ({pc:#x})"
        options=len(raw["metadata"]["alternatives"])
        code=dict(**common,id=raw["id"],start=pc,end=pc+n,label=label,source=source,
                  target_body_sha256=raw["target_body_sha256"],
                  source_kind="Independent Rust 1.95.0 ThinLTO probe with staged inlining attributes",
                  boundary_basis=f"Complete compiler STT_FUNC and #115 FDE, external caller, "
                                 f"{len(raw['metadata']['sites'])} LSDA rows, {options} aligned table "
                                 f"candidate(s), {len(r['relocations'])} open PLT32 references.")
        if r["relocations"]:
            code["relocations"]=dict(path=path("candidates.json"),pointer=["records",i,"relocations"])
        cols.append(code)
        for kind,text in META.items():
            obj=raw["metadata"][kind]
            if obj["status"]!="independent":
                require("data_source_offset" not in obj,"conditional publication")
                continue
            start,size=obj["address"],obj["data_size"]
            source=src("unwind.bin",obj["data_source_offset"],size)
            require(source["body_sha256"]==obj["sha256"],"unwind source")
            items.append(dict(**common,id=f"node115-i3910-rayon41-{kind}-{start:x}",
                      address=start,section=obj["section"],size=size,source=source,
                      label=f"{label} {text}",target_body_sha256=obj["sha256"],relocations=None,
                      source_kind="Independent Rust 1.95.0 FDE and LSDA with predicted ELF placement",
                      boundary_basis="Hidden text, FDE, index and LSDA. Single predicted address, "
                                     "logical exception bytes only."))
    require(len(cols)==4 and sum(w["end"]-w["start"] for w in cols)==3181,"text scope")
    require(len(items)==8 and sum(w["size"] for w in items)==390,"metadata scope")
    pins=["objects.json","forecast.json","anchors.json","controls.json","comparison.json"]
    if part!="code":
        pins.append("unwind.bin")
    if part!="data":
        pins+=["placed.bin","code.bin","candidates.json"]
    return dict(windows=cols if part!="data" else [],data_windows=items if part!="code" else [],
                evidence_sha256={path(n):sha((P/n).read_bytes()) for n in pins})


if __name__=="__main__":
    if sys.argv[1:] in (["--record"],["--check"]):
        conservative()
        proposals()
    else:
        print(json.dumps(proposals(*sys.argv[1:]),indent=2))
