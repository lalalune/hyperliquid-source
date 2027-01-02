"""Regenerate six Foundation replacements and three data proposals from static inputs."""
import argparse
import json
from pathlib import Path
from collections import Counter

from emit import emit
from place import HERE, ROOTS, WI, compiler_rows, edges, frames, predict, read, require, uc, digest
import controls

PREFIX = str(WI / HERE.name) + "/"


def encoded(value):
    return (json.dumps(value,indent=2,sort_keys=True)+"\n").encode()


def fields(w):
    spec=w["relocations"]
    value=json.loads(Path(spec["path"]).read_bytes())
    for key in spec["pointer"]:
        value=value[key]
    return [[p["offset"],p.get("kind",p.get("type")),p["addend"]] for p in value]


def body(w):
    spec=w["source"]
    data=Path(spec["path"]).read_bytes()
    if spec["encoding"]=="hex":
        data=bytes.fromhex(data.decode())
    i=spec["offset"]
    b=data[i:i+w["end"]-w["start"]]
    require(digest(b)==spec["body_sha256"],"frozen prior source")
    return b


def relocation_rows(rr):
    return [dict(offset=i,kind=k,addend=d) for i,k,d in rr]


def measure(elf,reg,rows,code,literals,metadata,notes):
    previous = {w["start"]:w for w in read("prior")}
    require(set(previous)==set(code),"previous entries")
    total=Counter()
    records=[]
    for role,(a,n) in ROOTS.items():
        old=previous[a]
        obj=old.get("prior_candidate",old)
        compiler=rows[role]
        original=bytes.fromhex(compiler["body"])
        rr=compiler["fields"]
        target=elf.read(a,n)
        elf.extent(a,a+n)
        require(old["component"]=="foundation" and old["target"]=="node115" and old["end"]==a+n
                and old["target_body_sha256"]==digest(target),"original owner or extent")
        require(original==body(obj) and rr==fields(obj),"compiler disagrees with original ET_REL")
        prior=body(old)
        remaining=fields(old)
        prior_offsets={i for i,_,_ in remaining}
        require(remaining==[x for x in rr if x[0] in prior_offsets],"prior relocation subset")
        projected=bytearray(original)
        for i,k,d in rr:
            if i not in prior_offsets:
                projected[i:i+4]=code[a][i:i+4]
        require(projected==prior,"different wave 4 solution")
        first=edges.bp.compare(original,target,relocation_rows(rr))
        second=edges.bp.compare(prior,target,relocation_rows(remaining))
        current=edges.bp.compare(code[a],target,[])
        require(first["relocation_qualified"] and second["relocation_qualified"] and
                current["raw_equal"] and current["relocation_bytes"]==0,"raw comparison")
        compiler_frame=frames.compile_frame(compiler)
        require(not uc.differences(compiler_frame,elf.file.frame(a)),"frame semantics")
        records.append(dict(start=a,end=a+n,id=old["id"],source_offset=total["bytes"],size=n,
                            source_body_sha256=digest(code[a]),target_body_sha256=digest(target),
                            original=first,previous=second,comparison=current))
        total.update(dict(bytes=n,unplaced=first["raw_equal_bytes"],previous=second["raw_equal_bytes"],
                          now=current["raw_equal_bytes"],fields=len(rr),remaining=len(remaining)))
        print(role,hex(a),n,"bytes, original",first["raw_equal_bytes"],"previous",
              second["raw_equal_bytes"],"now",current["raw_equal_bytes"],"fields",len(rr))
    require((total["bytes"],total["previous"],total["now"],total["fields"],total["remaining"])==
            (1760,1570,1760,66,53),"comparison totals")
    objects=[]
    for addr,b in literals:
        require(elf.section(addr)==".rodata","literal section")
        stats=edges.bp.compare_data(b,elf.read(addr,len(b)),[],elf.dyn,addr)
        require(stats["raw_equal"] and stats["relocation_bytes"]==0,"raw literal")
        objects.append(dict(address=addr,size=len(b),sha256=digest(b),comparison=stats))
        print("literal",hex(addr),len(b),"raw bytes")
    unwind=[]
    for (a,s),(addr,b) in sorted(metadata.items()):
        require(elf.section(addr)==s and elf.read(addr,len(b))==b,"metadata mismatch")
        require(reg.object(addr)[:2]==("equal",len(b)), "registered unwind predecessor")
        unwind.append(dict(owner=hex(a),section=s,address=hex(addr),size=len(b),sha256=digest(b)))
    print("Unwind records already registered",len(unwind),"bytes",sum(t["size"] for t in unwind))
    print("Comparison",dict(total))
    return dict(target_sha256=edges.SHA,records=records,data=objects,unwind=unwind,totals=dict(total),
                sources={name:digest((HERE/(name+".json")).read_bytes()) for name in
                         ("joined","checkpoint-listing","shared","app","publish-checkpoint","prior")},
                placement=notes)


def proposal(report,code,objects):
    proof=PREFIX+"records.json"
    def source(filename,offset,raw):
        return dict(path=PREFIX+filename,encoding="binary",offset=offset,length=len(raw),body_sha256=digest(raw))
    prior={r["start"]:r for r in read("prior")}
    text=bytearray()
    data=bytearray()
    replacements=[]
    additions=[]
    for a,raw in code.items():
        old=prior[a]
        new={k:old[k] for k in ("id","label","component","target","start","end","target_body_sha256")}
        new.update(source=source("placed.bin",len(text),raw),evidence=proof,prior_candidate=old,
                   source_kind="Rust 1.95.0 ThinLTO objects with disjoint x86-64 relocation placement",
                   boundary_basis="Full Rust STT_FUNC and #115 FDE, outside calls, all field bindings, CFA and exception records")
        replacements.append(new)
        text.extend(raw)
    labels=["Write failure message","Missing move source message","Move command word"]
    basis=["Between independently identified file path and invalid-command format",
           "Between the terminated Tokio source path and existing missing-file format",
           "Between the copy switches and command sequence and the temporary-directory word"]
    for (a,raw),label,reason in zip(objects,labels,basis,strict=True):
        additions.append(dict(id=f"node115-foundation-files34-{a:x}",target="node115",component="foundation",
                              address=a,section=".rodata",size=len(raw),label=f"{label} ({a:#x})",
                              target_body_sha256=digest(raw),evidence=proof,source=source("data.bin",len(data),raw),
                              source_kind="Compiler literal of the linked Rust 1.95.0 Foundation file helpers",
                              boundary_basis=reason+". All six functions and three literals withheld together."))
        data.extend(raw)
    pins={proof:digest(encoded(report)),PREFIX+"placed.bin":digest(text),PREFIX+"data.bin":digest(data)}
    return bytes(text),bytes(data),dict(windows=replacements,data_windows=additions,evidence_sha256=pins)


def live(reg,package):
    counts=Counter()
    for new in package["windows"]:
        old=new["prior_candidate"]
        a=new["start"]
        current=reg.code[a]
        state,size,owner,mask,raw=reg.function(a)
        require(size==new["end"]-a and owner=="foundation", "owner drift")
        if current==old:
            require(state=="normalized" and mask==4*len(fields(old)),"previous row")
            counts["predecessor"]+=1
        else:
            require(current==new and (state,mask,raw)==("equal",0,size),"different replacement")
            counts["placed"]+=1
    for new in package["data_windows"]:
        a,n=new["address"],new["size"]
        for left,w in reg.objects.items():
            if a<left+w["size"] and left<a+n:
                require(new==w and reg.object(a)[:2]==("equal",n),"overlapping data")
                counts["data"]+=1
    print("Live registry",dict(counts))


def main():
    parser=argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument("--self-test",action="store_true")
    parser.add_argument("--write",action="store_true")
    parser.add_argument("--out",type=Path,help="export both pre-integration proposals to scratch")
    parser.add_argument("--build",type=Path,help="output from build.sh and shared.py")
    parser.add_argument("--joined",type=Path,help="output from archive-dir32 joined.sh")
    args=parser.parse_args()
    for name in ("checkpoint-listing","shared","publish-checkpoint","app","joined"):
        directory=args.joined if name=="joined" else args.build
        if directory:
            fresh=emit(directory,name)
            require(fresh["records"]==read(name)["records"],name+" compiler output")
            print("Verified linked build",name,fresh["pie_sha256"])
    rows=compiler_rows()
    shared=read("shared")["records"]
    elf=edges.Elf()
    reg=edges.Registry(elf)
    print("Linux x86-64 node #115",edges.SHA)
    code,literals,metadata,notes=predict(elf,reg,rows,shared)
    print("Identical predictions with all 24 intervals erased using 00 and cc")
    report=measure(elf,reg,rows,code,literals,metadata,notes)
    text,data,package=proposal(report,code,literals)
    outputs={"placed.bin":text,"data.bin":data,"records.json":encoded(report)}
    if args.self_test or args.write:
        checks=controls.run(elf,reg,rows,shared,code,literals,metadata,notes)
        outputs["controls.json"]=encoded(checks)
        print("Rejected",checks["total"],checks["counts"])
    for name,b in outputs.items():
        if args.write:
            (HERE/name).write_bytes(b)
        require((HERE/name).read_bytes()==b,name+" drift")
    live(reg,package)
    if args.out:
        args.out.mkdir(parents=True,exist_ok=True)
        for name,key in (("replacements","windows"),("additions","data_windows")):
            part={**package,"windows":[],"data_windows":[],key:package[key]}
            part["evidence_sha256"]={k:h for k,h in package["evidence_sha256"].items()
                                     if k.endswith("records.json") or k.endswith("placed.bin" if key=="windows" else "data.bin")}
            (args.out/(name+".json")).write_bytes(encoded(part))
    print("PASS six full Foundation bodies, 39 literal bytes and 15 existing unwind records. No execution.")


if __name__=="__main__":
    main()
