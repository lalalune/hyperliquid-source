"""Reveal the 22 helpers only after sealing the whole-graph reconstruction."""
import argparse
from collections import Counter
from pathlib import Path
import json
import struct
import subprocess
import sys

from mask import DIGEST,HOME,P,PRIOR,WAVE,check,data,load,one,save,sha,word
from verify import bp,checked_fields,negative,obj_frame,read_source,show,unwind

BASE="d4566b0aaf3c228b9e6c77965a486df9ebc61e9d"
SEAL={
    "forecast.json":"064bbd0936cfc94f500d7156b4b506e03be4b6eb71ee9883a94223118cd545ce",
    "relations.json":"e15d7193f8d9992aeecfb8ffa0809af76b58ca06498d0f413ecc96f63e1e23cd",
    "inline.json":"ad4728462d5d4d4636474852d67d469c1bcd4b725e90634064612ccf18a4d669",
    "objects.json":"be98851bb13b063c4db3c178a5bafb0ac7aec7c0cda59fe58a27a6b519d25070",
    "payload.json":"1c92b2d62da3933e27b295c9cf96f43b41ea9efd9fe1d8a5d594dbe80567c01e",
    "queries.json":"691a90a62164e202d75c4d090d735ceed775f3d0cac5f60784c3fc7456ba2780",
    "previous.json":"ddbeae4e357c99a68302739075c183d8cf3750b69acca593cc928a50f7106fce",
    "positions.json":"f432dc5657f19742341e4aa0bc16091020d0569a5ded1af344d84b9766892a74"}


def check_history(windows):
    ids={r["id"] for r in windows}
    path="research/byte-windows/fp-abci.json"
    base=json.loads(subprocess.check_output(["git","show",BASE+":"+path]))
    original=sorted((w for w in base["windows"] if w["id"] in ids),key=lambda w:w["start"])
    check(original==windows,"base records")


def relink(w,plan,m,history):
    a,n=plan["start"],plan["size"]
    old=w.get("prior_candidate",w)
    fields=plan["destination_fields"]
    for r in (old,w):
        check(r["id"]==w["id"] and (a,a+n)==(r["start"],r["end"]) and
              r["component"]=="abci" and r["target"]=="node115" and
              r["target_body_sha256"]==w["target_body_sha256"],"scope and identity")
    check(old["relocations"]==dict(path=str(PRIOR/"records.json"),pointer=["models",plan["model"],"fields"])
          and Path(old["source"]["path"])==PRIOR/"bodies.bin","historical model")
    compiler=bytes.fromhex(m["body"])
    check(len(compiler)==n and read_source(old["source"])==compiler and
          sha(compiler)==plan["template_sha256"],"compiler provenance")
    check(checked_fields(fields)==checked_fields(m["fields"]) and
          plan["arity"]==m["count"] and plan["payload"]==m["payload"],"compiler RELAs")
    prior=bytearray(compiler)
    body=bytearray(compiler)
    current=[f for f in fields if f["role"]=="drop"]
    for f in fields:
        o=f["offset"]
        value=struct.pack("<i",f["destination"]-a-o+f["addend"])
        check(compiler[o:o+4]==bytes(4) and value.hex()==f["encoded"],"incorrect prediction")
        body[o:o+4]=value
        if f["role"]=="resume":
            prior[o:o+4]=value
    check(body.hex()==plan["predicted"] and sha(body)==plan["predicted_sha256"],"body prediction")
    if current:
        i=w["relocations"]["pointer"][1]
        entry,row=history["records"][i],history["windows"][i]
        check(w["id"]==entry["id"]==row["id"] and
              w["relocations"]==dict(path=str(WAVE/"comparison.json"),pointer=["records",i,"relocations"])
              and entry["relocations"]==checked_fields(current),"wave 2 masks")
        check(Path(w["source"]["path"])==WAVE/"placed.bin" and
              (a,a+n,w["source"]["offset"],sha(prior))==
              (entry["start"],entry["end"],entry["source_offset"],entry["source_body_sha256"]),
              "wave 2 source")
        resume=one(f for f in fields if f["role"]=="resume")
        measured=one(row["placed_relocations"])
        check(checked_fields([measured])==checked_fields([resume]) and
              int(measured["target_va"],16)==resume["destination"],"import disagreement")
    else:
        check(old==w and not fields,"unnecessary replacement")
    check(read_source(w["source"])==prior,"wave 2 reconstruction")
    return compiler,bytes(prior),bytes(body),current


def cfi(target,a,n,primary,second,pos,controls,totals):
    frame=target.frame(a)
    built=obj_frame(a,primary)
    check(frame["range"]==built["range"]==n and unwind.cause(built,frame)=="equal","FDE/CFI")
    loc=frame["fde"]
    raw=target._record_bytes(loc)
    pred=bytearray.fromhex(pos["predicted"])
    check(pos["start"]==a and pos["fde"]==loc and pos["cie"]==frame["cie_va"],"frame addresses")
    off=pos["lsda_gap"]
    check(off==(4 if frame["lsda"] else 0),"exception table")
    masked=bytearray(raw)
    table=frame["lsda"] or b""
    if off:
        masked[17:21]=bytes(4)
        check(loc+17+word(raw,17)==frame["lsda_va"],"revealed LSDA address")
        check(bytes.fromhex(primary["lsda"])[:len(table)]==table,"LSDA bytes")
    check(masked==pred,"unknown FDE bytes outside LSDA address")
    for k in ("cfa","cie","lsda"):
        if frame[k]:
            bad=dict(frame)
            bad[k]=bytes([frame[k][0]^1])+frame[k][1:]
            check(unwind.differences(built,bad)==[k],"mutation "+k)
            controls["changed_"+k]+=1
    for k in range(len(pred)):
        if 17<=k<17+off:
            continue
        pred[k]^=1
        check(pred!=masked,"accepted mutated frame")
        pred[k]^=1
        controls["changed_frame_byte"]+=1
    alt=None
    if second:
        other=obj_frame(a,second)
        why=unwind.cause(other,frame)
        alt=dict(compiler=show(other),comparison=why,differences=unwind.differences(other,frame))
        totals["writer_"+why]+=1
    totals.update(dict(frames=1,frame_bytes=len(raw),compared_frame_bytes=len(raw)-off,
                       open_lsda_address_bytes=off,lsda_bytes=len(table),sites=len(frame["sites"] or ())))
    return dict(compiler=show(built),native=show(frame),raw_frame=raw.hex(),comparison="equal",
                raw_frame_omissions=[[17,21]] if off else [],writer=alt)


def compare(history):
    for name,digest in SEAL.items():
        check(sha((P/name).read_bytes())==digest,"changed record "+name)
    forecast=load("forecast.json")
    positions=load("positions.json")
    objects=load("objects.json")
    typed=load("payload.json")
    previous=load("previous.json")
    if history:
        check_history(previous)
    initial=json.loads((PRIOR/"records.json").read_bytes())
    wave=json.loads((WAVE/"comparison.json").read_bytes())
    check(DIGEST==wave["target_sha256"]==initial["target_sha256"]==forecast["target_sha256"]
          ==positions["target_sha256"],"artifact")
    check(objects["models"]==initial["models"],"original compiler models")
    linked=[]
    for w,q,plan,hist in zip(previous,load("queries.json"),forecast["records"],initial["records"],strict=True):
        m=objects["models"][plan["model"]]
        check(q==dict(start=plan["start"],size=plan["size"]) and
              (hist["start"],hist["end"],hist["model"],hist["count"])==
              (w["start"],w["end"],plan["model"],plan["arity"]),"history")
        linked.append((w,plan,hist,m,*relink(w,plan,m,wave)))
    target=unwind.load_target()
    records=[]
    placed=bytearray()
    totals=Counter()
    controls=Counter()
    for w,plan,hist,m,compiler,prior,body,current in linked:
        a,n=w["start"],plan["size"]
        native=target.body(a,n)
        check(sha(native)==w["target_body_sha256"]==hist["sha256"],"target digest")
        first=bp.compare(compiler,native,m["fields"])
        old=bp.compare(prior,native,checked_fields(current))
        new=bp.compare(body,native,[])
        check(first["raw_equal_bytes"]==hist["raw_equal"] and
              all(x["relocation_qualified"] for x in (first,old,new)) and new["raw_equal"] and
              (bool(current)==(new["raw_equal_bytes"]>old["raw_equal_bytes"])),"raw comparison")
        observations=[]
        for f in plan["destination_fields"]:
            i=f["offset"]
            measured=a+i+word(native,i)-f["addend"]
            check(measured==f["destination"],"missed placement")
            observations.append(dict(offset=i,role=f["role"],observed=measured,
                                     expected=f["destination"],measured_bytes=native[i:i+4].hex()))
            if f["role"]=="drop":
                for alt in sorted(map(int,forecast["graph"])):
                    if alt==measured:
                        continue
                    bad=bytearray(body)
                    struct.pack_into("<i",bad,i,alt-a-i+f["addend"])
                    check(not bp.compare(bad,native,[])["raw_equal"],"wrong drop accepted")
                    controls["wrong_peer"]+=1
        check([o["observed"] for o in observations]==hist["edges"],"edge history")
        controls.update(negative(body,native,[],[dict(f,target=f["destination"]) for f in current]))
        k=str(plan["model"])
        frame=cfi(target,a,n,objects["sections"][k],
                  typed[forecast["helpers"][k]] if current else None,
                  positions["rows"][str(a)],controls,totals)
        records.append(dict(id=w["id"],start=a,end=a+n,size=n,source_offset=len(placed),source_length=n,
                            target_body_sha256=sha(native),source_body_sha256=sha(body),
                            compiler_sha256=sha(compiler),prior_sha256=sha(prior),payload=m["payload"],
                            arity=m["count"],replace=bool(current),compiler=first,predecessor=old,
                            comparison=new,raw_equal_bytes=n,fields=observations,relocations=[],frame=frame))
        placed.extend(body)
        totals.update(dict(windows=1,bytes=n,compiler_equal=first["raw_equal_bytes"],
                           compiler_fields=len(m["fields"]),prior_equal=old["raw_equal_bytes"],
                           prior_open=len(current),prior_masked=old["relocation_bytes"],
                           changed_windows=int(bool(current)),changed_window_bytes=n if current else 0,
                           exact=int(new["raw_equal"]),after_equal=new["raw_equal_bytes"],
                           open_fields=0,after_masked=new["relocation_bytes"]))
    check(totals["windows"]==22 and totals["bytes"]==19010 and totals["changed_windows"]==8
          and totals["prior_open"]==44 and totals["after_equal"]==19010 and
          totals["compared_frame_bytes"]==1756 and totals["sites"]==96,"scope")
    return dict(target_sha256=DIGEST,base=BASE,seal=SEAL,placed_sha256=sha(placed),summary=totals,
                records=records,controls=controls),bytes(placed),previous
def propose(report,previous):
    windows=[]
    for r,w in zip(report["records"],previous,strict=True):
        if not r["replace"]:
            continue
        source=dict(encoding="binary",path=str(HOME/"placed.bin"),offset=r["source_offset"],
                    length=r["size"],body_sha256=r["source_body_sha256"])
        new=dict(w,source=source,evidence=str(HOME/"comparison.json"),prior_candidate=w)
        del new["relocations"]
        windows.append(new)
    # Existing wave-2 importer still recovers the original compiler masks.
    sys.path.insert(0,str(WAVE))
    import rebuild
    entries,_=rebuild.discover_prior_entries(windows_override=windows,
                                              allowed_ids={w["id"] for w in windows})
    originals=[w["prior_candidate"]["prior_candidate"] for w in windows]
    for item,w in zip(entries,originals,strict=True):
        check(all(item[k]==w[k] for k in ("id","start","end","source")) and
              item["relocations"]==checked_fields(rebuild.resolve_relocs(w,{})),
              "historical importer")
    names=(*SEAL,"comparison.json","placed.bin")
    return dict(windows=windows,data_windows=[],
                evidence_sha256={str(HOME/name):sha((P/name).read_bytes()) for name in names})


if __name__=="__main__":
    ap=argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--history",action="store_true")
    ap.add_argument("--write",action="store_true")
    ap.add_argument("--proposal",type=Path)
    args=ap.parse_args()
    report,raw,old=compare(args.history)
    save("comparison.json",report,args.write)
    save("placed.bin",raw,args.write)
    side=data(propose(report,old))
    if args.proposal:
        args.proposal.write_bytes(side)
    print("summary",dict(report["summary"]))
    print("controls",dict(report["controls"]))
    for r in report["records"]:
        print(hex(r["start"]),r["payload"],r["arity"],r["size"],
              r["compiler"]["raw_equal_bytes"],r["predecessor"]["raw_equal_bytes"],
              r["comparison"]["raw_equal_bytes"],r["frame"]["comparison"])
    print(sha(raw),"placed.bin")
    print(sha((P/"comparison.json").read_bytes()),"comparison.json")
    print(sha(side),"replacements.json")
