#!/usr/bin/env python3
"""Replay one Foundation count, without executing the probes or the node."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct

from compiler import HERE, WI, digest, extract, frames, only, refs, require
from layout import Layout, blinded, edges, uc
import linked

NAME = "node115-i3927-startup-count-1500e50"
PREFIX = str(WI / HERE.name)+"/"
PRIOR = WI/"RE-009-i3910-storage-dec24-file-line-count"
ALLOCATION = [
    (".text",0x1500e50,1083),
    (".rodata",0x4659f2,2), (".rodata",0x4659f4,2), (".rodata",0x442df6,32),
    (".eh_frame_hdr",0xba2184,8), (".eh_frame",0x104aee8,84), (".gcc_except_table",0x175b68,32)
]


def encoded(x):
    return (json.dumps(x,indent=2,sort_keys=True)+"\n").encode()


def read(name):
    return json.loads((HERE/name).read_bytes())


def reject(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted a damaged case")


def predict(elf, registry, compiler):
    first = None
    for fill in (0,0xcc):
        masked = blinded(elf,ALLOCATION,fill)
        result = Layout(masked,registry).plan(compiler)
        require([(s,a,len(b)) for s,a,b in result[0]]==ALLOCATION, "withheld extents")
        if first is None:
            first=result
        require(result==first, "prediction depends on erased bytes")
    return first


def check_references(target, compiler, plan, builds):
    # The inherited checker is applied only after placement. It has no role in prediction.
    source=WI/"RE-009-i3910-storage-reference-check/verify.py"
    spec=importlib.util.spec_from_file_location("comparison",source)
    checks=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checks)
    stored, = read("references.json")
    checks.check(target,stored)
    require(stored["symbol"]==compiler["symbol"] and stored["sha256"]==digest(bytes.fromhex(compiler["body"])),
            "reference identity")
    for f,src,op in zip(stored["fields"],compiler["references"],plan["operands"],strict=True):
        require(all(src[k]==f[k] for k in ("offset","kind","delta","compiled")), "compiler provenance")
        require(f["to"]==("_Unwind_Resume" if f["offset"]==1079 else op["to"]), "placement vs reference")
    classes=Counter(row["class"] for row in stored["fields"])
    require(classes==dict(code=7,data=5,symbol=4,location=1,cell=3),"reference census")
    for path in builds:
        fresh, = refs.windows(path/"objects",target,[int(plan["start"],16)],None)
        del fresh["body"]
        fresh["harness"]=HERE.name
        require(fresh==stored, "classification drift")
        print("Verified all 20 current field classifications",path.name)
    return classes


def measurements(elf, compiler, rows):
    out=[]
    for s,a,b in rows:
        actual=elf.read(a,len(b))
        require(elf.section(a)==s and actual==b, (s,hex(a),"mismatch"))
        compare=(edges.bp.compare(b,actual,[]) if s==".text" else
                 edges.bp.compare_data(b,actual,[],elf.dyn,a))
        require(compare["raw_equal"] and compare["relocation_bytes"]==0,"raw comparison")
        out.append(dict(section=s,address=hex(a),size=len(b),sha256=digest(b),comparison=compare))
    _,a,body=rows[0]
    dynamic=elf.file.frame(a)
    built=frames.compile_frame(compiler)
    require(not uc.differences(dynamic,built),"target frame")
    fde=elf.file.fdes[a]
    require((fde["end"],fde["fde"],fde["lsda"])==(a+len(body),rows[5][1],rows[6][1]),"linked ranges")
    fields=[dict(offset=i,kind=k,addend=d) for i,k,d in compiler["fields"]]
    raw=bytes.fromhex(compiler["body"])
    old=edges.bp.compare(raw,elf.read(a,len(body)),fields)
    require(old["relocation_qualified"] and old["raw_equal_bytes"]==1007 and old["relocation_bytes"]==80,
            "original comparator")
    require(raw==(PRIOR/"bodies.bin").read_bytes(),"prior unplaced template")
    prior=(WI/"RE-012-node115-startup-count-1500e50/bodies.bin").read_bytes()
    require(len(prior)==1093 and len(prior)!=len(body),"historical #3927 extent")
    old_frame,=json.loads((PRIOR.with_name(PRIOR.name+"-unwind")/"records.json").read_bytes())
    require(old_frame["cfa"]==compiler["cfa"] and old_frame["cie"]==compiler["cie"]
            and old_frame["lsda"]==compiler["section"],"historical unwind")
    return dict(measured=out,prior=old,historical_1093=digest(prior))


def strict(a,b):
    require(a==b,"raw masked or different")


def controls(elf,reg,compiler,rows,report):
    counts=Counter()
    for sec,a,b in rows:
        target=elf.read(a,len(b))
        for i in range(len(b)):
            m=bytearray(b)
            m[i]^=1
            reject(strict,m,target)
            counts["single_bit_by_byte"]+=1
        for bad in (b[:-1],b+b"\0"):
            reject(strict,bad,target)
            counts["wrong_extent"]+=1
        for shift in (-1,1):
            reject(strict,b,elf.read(a+shift,len(b)))
            counts["shifted"]+=1
    body=rows[0][2]
    masks=[(i,4) for i,_,_ in compiler["fields"]]
    actual=elf.read(rows[0][1],len(body))
    for ref in compiler["references"]:
        i=ref["offset"]
        bad=bytearray(body)
        bad[i]^=1
        require(uc.same_code(bad,masks,actual),"masked control")
        reject(strict,bad,actual)
        counts["wrong_fields_hidden_by_normalization"]+=1
    for item in report["operands"]:
        i=item["offset"]
        for option in report["candidates"].get(str(i),()):
            if option==item["to"]:
                continue
            require(item["kind"] in (2,4),"unexpected alias")
            bad=bytearray(body)
            struct.pack_into("<i",bad,i,int(option,16)-rows[0][1]-i-4)
            require(uc.same_code(bad,masks,actual),"ambiguous form")
            reject(strict,bad,actual)
            counts["other_same_shape_targets"]+=1
    reject(strict,rows[1][2]+rows[2][2],rows[2][2]+rows[1][2])
    counts["argument_order"]+=1
    for case in ("joined10","joined20"):
        bad=read(case+".compiler.json")
        require(bad["body"]==compiler["body"], "control must retain the counter")
        row=only((r for r in bad["references"] if r["offset"]==135),case)
        wanted=bytes.fromhex(row["child"])
        q=report["operands"][3]
        target=elf.read(int(q["to"],16),469)
        masks=[(pos,4) for pos in row["compiled"]["fields"]]
        require(len(wanted)!=469 or not uc.same_code(wanted,masks,target), "wrong Quoter accepted")
        failed=Layout(blinded(elf,ALLOCATION,0xcc),reg)
        reject(failed.function,row)
        counts["linked_wrong_quoter"]+=1
        print("Rejected",case,"Quoter",len(wanted),"B",digest(wanted))
    # Non-subject witnesses are acceptance inputs, not arbitrary bytes near a matching body.
    for owner,offset,prefix in ((0x150d330,0x1be,"e8"),(0x15028f0,0x1e6,"e8"),(0x1502da0,0x155,"488d05")):
        test=Layout(blinded(elf,ALLOCATION,0),reg)
        reject(test.field,owner,offset+1,prefix)
        counts["misaligned_witness"]+=1
    # Both writable cells have the same initial bytes. Only the actual callback
    # distinguishes the argument cache from the executable name cache here.
    require(elf.read(0x64f0190,32)==elf.read(0x64f01c0,32) and
            elf.dyn[0x64f0190]==(8,0x15689d0), "independent PROGRAM cell")
    by={row["offset"]:row for row in compiler["references"]}
    for at,bad in ((0x64f01c0,elf.dyn[0x64f0190]), (0x63fe268,elf.dyn[0x63fe270]),
                   (0x63fb870,(8,elf.dyn[0x63fb870][1]+1))):
        masked=blinded(elf,ALLOCATION,0xcc)
        masked.dyn=dict(masked.dyn)
        masked.dyn[at]=bad
        reject(Layout(masked,reg).anchors,by)
        counts["wrong_anchor_addend"]+=1
    return counts


def additions(report,rows):
    data=bytearray()
    code=rows[0][2]
    labels=["wc command","Line count switch","Empty word-count diagnostic",
            "Unwind search index","Frame description entry","Exception table"]
    why=["Unmerged two-byte compiler literal before the switch",
         "Unmerged two-byte compiler literal after the command",
         "A full NUL-terminated compiler format element between independently referenced strings",
         "One index pair at the PC rank of the whole Foundation counter",
         "One CIE-relative FDE between complete neighboring records",
         "One compiler LSDA bounded by neighboring exception records"]
    proof=PREFIX+"records.json"
    def src(name,offset,b):
        return dict(encoding="binary",path=PREFIX+name,offset=offset,length=len(b),body_sha256=digest(b))
    window=dict(target="node115",component="foundation",id=NAME,
                label="Count the lines of a file with wc -l (0x1500e50)",start=rows[0][1],end=rows[0][1]+len(code),
                target_body_sha256=digest(code),evidence=proof,source=src("placed.bin",0,code),relocations=None,
                source_kind="Rust 1.95.0 ThinLTO with filtered shlex and disjoint x86-64 relocation placement",
                boundary_basis="Complete #115 FDE and Rust STT_FUNC, reconstructed using an outside call and 20 bound fields")
    window['prior_candidate']=read("prior.json")["normalized"]
    objects=[]
    for (section,a,b),label,basis in zip(rows[1:],labels,why,strict=True):
        objects.append(dict(target="node115",component="foundation",
                            id=f"node115-foundation-3910-file-lines-{a:x}",address=a,section=section,size=len(b),
                            label=label+" of file_n_lines (0x1500e50)",evidence=proof,
                            source=src("data.bin",len(data),b),target_body_sha256=digest(b),
                            source_kind="Rust 1.95.0 compiler objects and disjoint placement for file_n_lines",
                            boundary_basis=basis+" for the function at 0x1500e50. All code and data proposals erased together."))
        data.extend(b)
    pins={proof:digest(encoded(report)),PREFIX+"placed.bin":digest(code),PREFIX+"data.bin":digest(data)}
    return bytes(data),dict(schema_version=1,windows=[window],data_windows=objects,evidence_sha256=pins)


def live(reg,proposed,archive):
    expected,=proposed["windows"]
    before=reg.code[expected["start"]]
    require(all(before[k]==expected[k] for k in ("id","component","start","end","target_body_sha256")), "ownership")
    priors=read("prior.json")
    old,normalized=priors["historical"],priors["normalized"]
    prior=json.loads((PRIOR/"proposed-window.json").read_bytes())
    require(normalized==dict(prior["window"],id=prior["replaces"]["id"]) and
            old["id"]==normalized["id"]==NAME and old["comparison_mode"]==prior["replaces"]["comparison_mode"]
            and old["source"]["length"]==1093 and old["source"]["body_sha256"]==archive["historical_1093"] and
            normalized["source"]["body_sha256"]==digest((PRIOR/"bodies.bin").read_bytes()) and
            expected["prior_candidate"]==normalized and
            all(old[k]==normalized[k]==expected[k] for k in ("component","start","end","target_body_sha256")),
            "prior candidate provenance")
    if before==old:
        state="prior extent mismatch"
    elif before==normalized:
        require(reg.function(before["start"])==("normalized",1083,"foundation",80,1007), "unplaced prior")
        state="upstream relocation-qualified"
    else:
        require(before==expected and reg.function(before["start"])==("equal",1083,"foundation",0,1083),
                "unexpected code conflict")
        state="fully placed"
    seen=0
    for row in proposed["data_windows"]:
        a=row["address"]
        for start,w in reg.objects.items():
            if a<w["size"]+start and start<a+row["size"]:
                require(w==row and reg.object(start)[0]=="equal","intersecting data")
                seen+=1
    print("Live Foundation row",state,"and",seen,"proposed data entries present without conflicts")


def main():
    ap=argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--write",action="store_true")
    ap.add_argument("--additions",type=Path)
    ap.add_argument("--build",type=Path,action="append",default=[])
    ap.add_argument("--self-test",action="store_true")
    args=ap.parse_args()
    data=read("compiler.json")
    for build in args.build:
        fresh=extract(build/"objects")
        require(fresh==data,"ET_REL capture drift")
        pie=linked.check(build/"app",fresh)
        print("Complete PIE and 20 linked references",build.name, pie["sha256"])
    elf=edges.Elf()
    require(digest(elf.file.data)==edges.SHA,"target identity")
    print("Linux x86-64 node #115",edges.SHA)
    reg=edges.Registry(elf)
    rows,report=predict(elf,reg,data)
    archive=measurements(elf,data,rows)
    report.update(node115_sha256=edges.SHA, compiler_sha256=digest((HERE/"compiler.json").read_bytes()), **archive)
    print("Prediction under both fills",[(s,hex(a),len(b)) for s,a,b in rows])
    report["classes"]=check_references(refs.Target(),data,report,args.build)
    print("Reference classes",dict(report["classes"]))
    if args.self_test or args.write:
        counts=controls(elf,reg,data,rows,report)
        print("Rejected",sum(counts.values()),dict(counts))
        if args.write:
            (HERE/"controls.json").write_bytes(encoded(counts))
        require(encoded(counts)==(HERE/"controls.json").read_bytes(),"control drift")
    blob,proposal=additions(report,rows)
    if args.write:
        (HERE/"placed.bin").write_bytes(rows[0][2])
        (HERE/"data.bin").write_bytes(blob)
        (HERE/"records.json").write_bytes(encoded(report))
    for name,want in (("placed.bin",rows[0][2]),("data.bin",blob),("records.json",encoded(report))):
        require((HERE/name).read_bytes()==want,name+" differs")
    live(reg,proposal,archive)
    if args.additions:
        args.additions.write_bytes(encoded(proposal))
    print("PASS 1083/1083 text and 160/160 data, no normalization, no execution")


if __name__=="__main__":
    main()

