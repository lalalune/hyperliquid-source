"""Compare only after the complete list of choices and abstentions is frozen."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from hidden import DIGEST,HOME,P,ITEM,check,load,one,save,sha,word
sys.path.insert(0,"tools")
import byte_progress as bp
import unwind_compare_115 as unwind

WAVE=ITEM/"RE-009-i3923-abci-relocations-wave2-115"
SEAL={"forecast.json":"84bed9d264a2a5f70ffe8b237bf990825b678a3cb09d0e41a93a387d768ac200",
      "exterior.json":"9f6f8971928755d71db3382825d0d0404b3525b8b9a9ff520a91fe5ca544379c",
      "objects.json":"3821de313bafa903cbf15da030a24017edc0f8b02c759e65c80c6977afccd5cd",
      "previous.json":"bcd62bd3a8f9363c04f33aaa1399ca314a2b18c613f601f88430ffdadb57cb43"}


def sealed():
    for name,digest in SEAL.items():
        check(sha((P/name).read_bytes())==digest,"seal "+name)


def read_source(desc):
    a,n=desc["offset"],desc["length"]
    raw=Path(desc["path"]).read_bytes()[a:a+n]
    check(desc["encoding"]=="binary" and n==len(raw) and sha(raw)==desc["body_sha256"],"source slice")
    return raw


def checked_fields(fields):
    return [dict(offset=f["offset"],kind=f["kind"],addend=f["addend"],width=4) for f in fields]


def inherit(w,entry,row,query,compiler,fields):
    a=w["start"]
    check(w["component"]=="abci" and w["target"]=="node115","owner")
    for key in ("id","start","end"):
        check(w[key]==entry[key]==w["prior_candidate"][key],"historical identity")
    check(Path(w["source"]["path"])==WAVE/"placed.bin" and
          w["source"]["offset"]==entry["source_offset"] and
          w["source"]["body_sha256"]==entry["source_body_sha256"],"wave2 source")
    check(w["prior_candidate"]["relocations"]==dict(
          path=str(ITEM/("RE-002-node115-elf-root-"+query["family"])/"records.json"),
          pointer=["models",query["model"],"fields"]),"source model")
    check(compiler==read_source(w["prior_candidate"]["source"]),"original exact compiler")
    raw=bytearray(compiler)
    unplaced={f["offset"]:f for f in checked_fields(fields)}
    check(w["id"]==row["id"] and a==int(row["start"],16),"historical record")
    for f in row["placed_relocations"]:
        off=f["offset"]
        check(unplaced.pop(off)==checked_fields([f])[0],"historic RELA")
        struct.pack_into("<i",raw,off,int(f["target_va"],16)+f["addend"]-a-off)
    check(list(unplaced.values())==entry["relocations"] and list(unplaced)==query["offsets"],"old masks")
    check(raw==read_source(w["source"]),"relink predecessor")
    return bytes(raw)


def place(source,a,masks,plans):
    check(checked_fields(plans)==masks,"wrong forecast masks")
    raw=bytearray(source)
    rest=[]
    for field,reloc in zip(plans,masks,strict=True):
        off=field["offset"]
        check(raw[off:off+4]==bytes(4),"nonzero unassigned input")
        if field["target"] is None:
            rest.append(reloc)
        else:
            disp=field["target"]+field["addend"]-a-off
            check(field["proof"] and field["predicted"]==struct.pack("<i",disp).hex(),"changed forecast")
            struct.pack_into("<i",raw,off,disp)
    return bytes(raw),rest


def obj_frame(a,s):
    cie,fde,lsda=[bytes.fromhex(s[k]) for k in ("cie","fde","lsda")]
    check(len(fde)==word(fde)+4 and len(cie)==word(cie)+4 and fde[8:12]==bytes(4),"compiler frame")
    def type_name(k,raw):
        check(raw==0,"type binding")
        return None
    table=unwind.parse_lsda(lsda,0,len(lsda),type_name) if lsda else None
    check(not table or not any(lsda[len(table["raw"]):]),"LSDA padding")
    cfa=unwind.strip_lsda(fde[16:],0x1b if lsda else None)
    return unwind.record(a,word(fde,12),cfa,cie,"rust_eh_personality" if lsda else None,table)


def show(rec):
    return {k:(v.hex() if isinstance(v,bytes) else v) for k,v in rec.items()}


def assert_comparable(raw,expected):
    check(raw==expected,"changed unmasked body")


def negative(raw,target,rest,plans):
    skipped={i for f in rest for i in range(f["offset"],f["offset"]+4)}
    expected=bytearray(target)
    for i in skipped:
        expected[i]=0
    assert_comparable(raw,expected)
    counts=Counter()
    test=bytearray(raw)
    for i in range(len(raw)):
        if i in skipped:
            continue
        test[i]^=1
        try:
            assert_comparable(test,expected)
        except ValueError:
            counts["changed_byte"]+=1
        else:
            raise ValueError("code mutation accepted")
        test[i]^=1
    for f in plans:
        if f["target"] is not None:
            for bit in range(32):
                i=f["offset"]+bit//8
                test[i]^=1<<(bit%8)
                try:
                    assert_comparable(test,expected)
                except ValueError:
                    counts["changed_displacement_bit"]+=1
                else:
                    raise ValueError("field mutation accepted")
                test[i]^=1<<(bit%8)
    return counts


def verify():
    sealed()
    history=json.loads((WAVE/"comparison.json").read_bytes())
    claims=load("forecast.json")
    queries=load("queries.json")
    objects=load("objects.json")
    old=load("previous.json")
    check(history["target_sha256"]==claims["sha256"]==DIGEST,"image")
    # Re-link each entire function before opening the captured artifact.
    linked=[]
    for w,q,plan in zip(old,queries,claims["records"],strict=True):
        a=w["start"]
        n=w["end"]-a
        check(a==q["start"]==plan["start"] and q["size"]==n and q["family"]==plan["family"],"query")
        ptr=w["relocations"]
        i=ptr["pointer"][1]
        check(ptr==dict(path=str(WAVE/"comparison.json"),pointer=["records",i,"relocations"]),"wave2 masks")
        era=history["records"][i]
        c=objects[q["family"]][str(q["model"])]
        compiler=bytes.fromhex(c["model"]["body"])
        prior=inherit(w,era,history["windows"][i],q,compiler,c["model"]["fields"])
        body,rest=place(prior,a,era["relocations"],plan["fields"])
        linked.append((w,plan,compiler,prior,body,rest,era,c))
    target=unwind.load_target()
    out=bytearray()
    negative_totals=Counter()
    frame_causes=Counter()
    data=[]
    totals=Counter()
    for w,plan,compiler,prior,body,rest,era,c in linked:
        a,n=w["start"],len(body)
        native=target.body(a,n)
        check(sha(native)==w["target_body_sha256"],"authenticated body")
        obj=obj_frame(a,one(c["sections"]))
        frame=target.frame(a)
        check(obj["range"]==frame["range"]==n,"FDE mismatch")
        why=unwind.cause(obj,frame)
        frame_causes[why]+=1
        before=bp.compare(compiler,native,c["model"]["fields"])
        wave=bp.compare(prior,native,era["relocations"])
        after=bp.compare(body,native,rest)
        check(all(row["relocation_qualified"] for row in (before,wave,after)),"invalid masked comparison")
        observations=[]
        for f in plan["fields"]:
            o=f["offset"]
            measured=a+o+word(native,o)-f["addend"]
            item=dict(offset=o,observed=measured,forecast=f["target"],role=f["role"],
                      observed_bytes=native[o:o+4].hex(),predicted_bytes=body[o:o+4].hex())
            if f["target"] is not None:
                check(f["target"]==measured,"held-out forecast missed")
                item["outcome"]="equal"
            else:
                item["outcome"]="unresolved"
                item["among_choices"]=measured in f["candidates"]
                totals["open_in_alternatives"]+=int(item["among_choices"])
            observations.append(item)
        negative_totals.update(negative(body,native,rest,plan["fields"]))
        for key in ("cfa","cie","lsda"):
            if frame[key]:
                change=dict(frame)
                change[key]=bytes([frame[key][0]^1])+frame[key][1:]
                check(unwind.differences(frame,change)==[key],"mutated "+key)
                negative_totals["changed_"+key]+=1
        check(after["raw_equal_bytes"]>wave["raw_equal_bytes"],"no improvement")
        row=dict(start=a,end=a+n,id=w["id"],source_offset=len(out),source_length=n,size=n,
                 target_body_sha256=sha(native),source_body_sha256=sha(body),
                 compiler_sha256=sha(compiler),prior_sha256=sha(prior),
                 family=plan["family"],fields=observations,relocations=rest,compiler=before,
                 predecessor=wave,comparison=after,raw_equal_bytes=after["raw_equal_bytes"],
                 frame=dict(comparison=why,differences=unwind.differences(obj,frame),
                            compiler=show(obj),native=show(frame)))
        data.append(row)
        out.extend(body)
        totals.update(dict(windows=1,bytes=n,compiler_equal=before["raw_equal_bytes"],
                           compiler_fields=len(c["model"]["fields"]),prior_equal=wave["raw_equal_bytes"],
                           prior_open=len(plan["fields"]),after_equal=after["raw_equal_bytes"],
                           open=len(rest),predicted=len(plan["fields"])-len(rest),
                           exact=int(after["raw_equal"]),masked_bytes=after["relocation_bytes"],
                           sites=len(frame["sites"] or ()),lsda_bytes=len(frame["lsda"] or b""),
                           frame_bytes=len(target._record_bytes(frame["fde"]))))
    check(totals["windows"]==58 and totals["bytes"]==45515 and totals["predicted"]==243 and
          totals["open"]==41 and totals["after_equal"]==45351 and totals["exact"]==25,"scope")
    report=dict(target_sha256=DIGEST,seal=SEAL,placed_sha256=sha(out),summary=totals,
                frame_summary=frame_causes,controls=negative_totals,records=data)
    return report,bytes(out),old


def propose(report,old):
    windows=[]
    for i,(row,w) in enumerate(zip(report["records"],old,strict=True)):
        source=dict(path=str(HOME/"placed.bin"),encoding="binary",offset=row["source_offset"],
                    length=row["size"],body_sha256=row["source_body_sha256"])
        new=dict(w,source=source,prior_candidate=w,evidence=str(HOME/"comparison.json"))
        if row["relocations"]:
            new["relocations"]=dict(path=new["evidence"],pointer=["records",i,"relocations"])
        else:
            del new["relocations"]
        windows.append(new)
    names=(*SEAL,"comparison.json","placed.bin","bridge.json","queries.json","models.json")
    return dict(windows=windows,data_windows=[],
                evidence_sha256={str(HOME/name):sha((P/name).read_bytes()) for name in names})


if __name__=="__main__":
    ap=argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    ap.add_argument("--proposal",type=Path)
    args=ap.parse_args()
    report,raw,old=verify()
    save("comparison.json",report,args.write)
    save("placed.bin",raw,args.write)
    proposal=propose(report,old)
    proposal_bytes=(json.dumps(proposal,indent=2,sort_keys=True)+"\n").encode()
    if args.proposal:
        args.proposal.write_bytes(proposal_bytes)
    for section in ("summary","frame_summary","controls"):
        print(section,dict(report[section]))
    print(sha(raw),"placed.bin")
    print(sha((P/"comparison.json").read_bytes()),"comparison.json")
    print(sha(proposal_bytes),"replacements.json")
