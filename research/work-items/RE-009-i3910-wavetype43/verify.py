"""Rebuild from Rust through three prior layers and compare only after sealing."""
import argparse
from collections import Counter
import importlib.util
import json
from pathlib import Path
import struct
import sys

from forecast import HERE,RAY,ORDER,write_or_verify
sys.path.insert(0,str(RAY))
from hidden import DIGEST,check,load,one,sha,word
spec=importlib.util.spec_from_file_location("raywave42_check",RAY/"verify.py")
rv=importlib.util.module_from_spec(spec)
spec.loader.exec_module(rv)
HOME=Path("research/work-items/RE-009-i3910-wavetype43")
SEALED={"forecast.json":"de15993ca875dad3a2b0fc3dff2c497f1273a78cf573c9dd2a6cf87a3839c4e7",
        "exterior.json":"cdc717ca73d095308679008ddc5005f993d1a4f87170863f1cd1d5e1b459a107",
        "previous.json":"9e14f0b291588b2b3186a3862cf5d2d90c7409f815496a77d80bfc587dd070af",
        "order.json":ORDER}


def reject(fun,label,controls):
    try:
        fun()
    except ValueError:
        controls[label]+=1
        return
    raise ValueError(label+" accepted")


def relink(controls):
    for name,digest in SEALED.items():
        check(sha((HERE/name).read_bytes())==digest,"seal "+name)
    rv.sealed()
    pred=json.loads((HERE/"forecast.json").read_bytes())
    prev=json.loads((HERE/"previous.json").read_bytes())
    old=load("previous.json")
    queries=load("queries.json")
    objects=load("objects.json")
    forecasts=load("forecast.json")["records"]
    hist=json.loads((rv.WAVE/"comparison.json").read_bytes())
    prior=load("comparison.json")
    check(DIGEST==hist["target_sha256"]==prior["target_sha256"]==pred["sha256"],"image")
    scope={(r["start"],r["offset"]):r for r in pred["records"]}
    check(len(scope)==25 and len(prev)==24,"total scope")
    linked=[]
    used=set()
    for w in prev:
        a=w["start"]
        i=w["relocations"]["pointer"][1]
        q=queries[i]
        m=objects[q["family"]][str(q["model"])]
        raw=bytes.fromhex(m["model"]["body"])
        plan,entry=forecasts[i],prior["records"][i]
        check(w["prior_candidate"]==old[i] and w["component"]=="abci" and w["target"]=="node115","identity")
        check(all(w[k]==old[i][k] for k in ("id","component","target","start","end","target_body_sha256")),
              "owner or boundary")
        check(q["start"]==plan["start"]==entry["start"]==a and
              w["end"]==entry["end"]==a+q["size"]==a+len(raw),"extents")
        check(w["relocations"]==dict(path=str(RAY/"comparison.json"),pointer=["records",i,"relocations"])
              and w["evidence"]==str(RAY/"comparison.json") and w["source"]["path"]==str(RAY/"placed.bin")
              and w["source"]["offset"]==entry["source_offset"],"raywave42 source")
        j=old[i]["relocations"]["pointer"][1]
        era=hist["records"][j]
        second=rv.inherit(old[i],era,hist["windows"][j],q,raw,m["model"]["fields"])
        third,masks=rv.place(second,a,era["relocations"],plan["fields"])
        check(third==rv.read_source(w["source"]) and masks==entry["relocations"],"rebuild raywave42")
        undecided={f["offset"]:f for f in plan["fields"] if f["target"] is None}
        check(rv.checked_fields(undecided.values())==masks,"unassigned fields")
        claims=[]
        for k,f in undecided.items():
            new=scope.get((a,k))
            if new:
                check(f["candidates"]==new["choices"] and new["target"] in new["ordered"],"prior domain")
                used.add((a,k))
            claims.append(new or f)
        body,rest=rv.place(third,a,masks,claims)
        check(len(rest)<len(masks) and body!=third,"no progress")
        reject(lambda:rv.place(third,a,masks[:-1],claims),"removed_mask",controls)
        for index,r in enumerate(claims):
            if r["target"] is not None:
                bad=claims.copy()
                bad[index]=dict(r,target=r["target"]+1)
                reject(lambda:rv.place(third,a,masks,bad),"changed_binding",controls)
        linked.append((w,q,m,raw,second,third,masks,body,rest,claims,entry,era))
    check(used==set(scope),"unconsumed predictions")
    return linked


def verify():
    controls=Counter()
    linked=relink(controls)
    target=rv.unwind.load_target()
    records=[]
    out=bytearray()
    totals=Counter()
    reasons=Counter()
    for w,q,m,raw,second,third,masks,body,rest,claims,entry,era in linked:
        a,n=w["start"],len(body)
        native=target.body(a,n)
        check(sha(native)==w["target_body_sha256"]==entry["target_body_sha256"],"body digest")
        before=rv.bp.compare(raw,native,m["model"]["fields"])
        wave=rv.bp.compare(second,native,era["relocations"])
        prior=rv.bp.compare(third,native,masks)
        after=rv.bp.compare(body,native,rest)
        check(all(x["relocation_qualified"] for x in (before,wave,prior,after)),"unexpected code disagreement")
        check(prior==entry["comparison"] and before==entry["compiler"] and wave==entry["predecessor"],
              "historical comparison")
        check(after["raw_equal_bytes"]>prior["raw_equal_bytes"],"raw gain")
        controls.update(rv.negative(body,native,rest,claims))
        results=[]
        for r in claims:
            if r["target"] is None:
                continue
            k=r["offset"]
            x=a+k-r["addend"]+word(native,k)
            check(x==r["target"] and r["predicted"]==native[k:k+4].hex(),"sealed prediction failed")
            alternatives=[]
            for alt in r["choices"]:
                if alt==x:
                    continue
                other=bytearray(body)
                struct.pack_into("<i",other,k,alt+r["addend"]-a-k)
                cmp=rv.bp.compare(other,native,rest)
                check(not cmp["relocation_qualified"],"alternate descriptor passed")
                alternatives.append([alt,other[k:k+4].hex(),cmp["non_relocation_difference_offsets"]])
                controls["alternate_descriptor"]+=1
            results.append(dict(offset=k,name=r["name"],role=r["role"],proof=r["proof"],
                                observed=x,forecast=r["target"],predicted_bytes=r["predicted"],
                                observed_bytes=native[k:k+4].hex(),alternatives=alternatives))
        obj=rv.obj_frame(a,one(m["sections"]))
        frame=target.frame(a)
        check(obj["range"]==n==frame["range"],"incorrect function extent")
        diff=rv.unwind.differences(obj,frame)
        cause=rv.unwind.cause(obj,frame)
        reasons[cause]+=1
        check(entry["frame"]["comparison"]==cause and entry["frame"]["differences"]==diff,"frame regression")
        for key in ("cfa","cie","lsda"):
            if frame[key]:
                changed=dict(frame)
                changed[key]=bytes([frame[key][0]^1])+frame[key][1:]
                check(rv.unwind.differences(frame,changed)==[key],"corrupt "+key)
                controls["changed_"+key]+=1
        fde=target._record_bytes(frame["fde"])
        record=dict(start=a,end=a+n,size=n,id=w["id"],family=q["family"],source_offset=len(out),source_length=n,
                    target_body_sha256=sha(native),source_body_sha256=sha(body),compiler_sha256=sha(raw),
                    prior_sha256=sha(third),compiler=before,wave2=wave,predecessor=prior,comparison=after,
                    raw_equal_bytes=after["raw_equal_bytes"],fields=results,relocations=rest,
                    frame=dict(differences=diff,comparison=cause,compiler=rv.show(obj),native=rv.show(frame),
                               fde_hex=fde.hex(),object_fde_hex=one(m["sections"])["fde"]))
        records.append(record)
        out.extend(body)
        totals.update(dict(windows=1,bytes=n,compiler_equal=before["raw_equal_bytes"],
                           compiler_fields=len(m["model"]["fields"]),wave2_equal=wave["raw_equal_bytes"],
                           prior_equal=prior["raw_equal_bytes"],prior_open=len(masks),
                           after_equal=after["raw_equal_bytes"],exact=int(after["raw_equal"]),
                           open=len(rest),predicted=len(results),masked_bytes=after["relocation_bytes"],
                           sites=len(frame["sites"] or ()),lsda_bytes=len(frame["lsda"] or b""),
                           frame_bytes=len(fde)))
    check((totals["windows"],totals["predicted"],totals["exact"],totals["open"])==(24,25,19,5),
          "scope or mixed rows")
    check(controls["alternate_descriptor"]==82 and controls["changed_displacement_bit"]==800,"negative count")
    report=dict(target_sha256=DIGEST,seal=SEALED,placed_sha256=sha(out),summary=totals,
                frame_summary=reasons,controls=controls,records=records)
    return report,bytes(out),[row[0] for row in linked]


def propose(report,old):
    windows=[]
    for i,(r,w) in enumerate(zip(report["records"],old,strict=True)):
        source=dict(path=str(HOME/"placed.bin"),encoding="binary",offset=r["source_offset"],
                    length=r["source_length"],body_sha256=r["source_body_sha256"])
        new=dict(w,source=source,prior_candidate=w,evidence=str(HOME/"comparison.json"))
        if r["relocations"]:
            new["relocations"]=dict(path=new["evidence"],pointer=["records",i,"relocations"])
        else:
            del new["relocations"]
        check(all(new[k]==w[k] for k in ("component","target","start","end","id","target_body_sha256")),
              "proposal identity")
        windows.append(new)
    names=(*SEALED,"comparison.json","placed.bin")
    return dict(windows=windows,data_windows=[],
                evidence_sha256={str(HOME/k):sha((HERE/k).read_bytes()) for k in names})


if __name__=="__main__":
    ap=argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    ap.add_argument("--proposal",type=Path)
    args=ap.parse_args()
    report,data,old=verify()
    for r in report["records"]:
        print(hex(r["start"]),r["size"],r["predecessor"]["raw_equal_bytes"],r["raw_equal_bytes"],
              "open",len(r["relocations"]),"frame",r["frame"]["comparison"])
    for k in ("summary","controls","frame_summary"):
        print(k,dict(report[k]))
    write_or_verify("comparison.json",report,args.write)
    write_or_verify("placed.bin",data,args.write)
    candidate=(json.dumps(propose(report,old),sort_keys=True,indent=2)+"\n").encode()
    if args.proposal:
        args.proposal.write_bytes(candidate)
    print(sha(candidate),"replacements.json")
