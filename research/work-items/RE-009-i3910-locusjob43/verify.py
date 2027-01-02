"""Rebuild forecasts then compare eight prior Linux #115 Locus registrations."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import subprocess
import sys

import caller
import predict as pred
from predict import (SUBJECTS, NODE, BR, CB, INWORKER, JOIN, FOLDER, LOCAL, SHARED, WRITER,
                     HERE, WORK, check, sha, dump, graph, read_models, link, predict,
                     word, field, pick, image)
sys.path.insert(0,"tools")
import byte_progress as bp
import unwind_compare_115 as u

BASE="d4566b0aaf3c228b9e6c77965a486df9ebc61e9d"
PREFIX="research/work-items/RE-009-i3910-locusjob43/"
PINS={
    "prediction.json":"8083820ae13c95c764dde6794634e9511860db6a6fbe850c1238f7b849da8ca9",
    "placed.bin":"0d80b1549f4e82b8cc0a139bd5fd5b355b3d88d13f4f567df24d01a63e4362c1",
    "caller.json":"d8498159f18534d3aaf8cf0b64b081d0ca63dbd777aa030287385c284fc4dc52",
    "previous.json":"4d78138a1cde70cbac137361d16331884bfb00298ae82f97259a7889e1a54eef",
    "registry.json":"3ae119a3c7b34d7b24f0963b193ed1de769113d0eec986cbdb1908515e898785",
}


def previous(check_git):
    for filename in ("INPUTS.sha256","BUILD.sha256"):
        lines=(HERE/filename).read_text().splitlines()
        for line in lines:
            pin,path=line.split("  ",1)
            check(sha(Path(path).read_bytes())==pin,path)
        print("PASS",filename,len(lines),sha((HERE/filename).read_bytes()))
    hist=json.loads((HERE/"previous.json").read_bytes())
    check(len(hist)==8 and set(hist)==set(map(hex,SUBJECTS)),"prior scope")
    if check_git:
        source=json.loads((HERE/"registry.json").read_bytes())
        found={}
        for file,h in source.items():
            blob=subprocess.check_output(["git","show",BASE+":"+file])
            check(sha(blob)==h,"prior shard hash")
            for row in json.loads(blob)["windows"]:
                a=row["start"]
                if a in SUBJECTS:
                    check(hex(a) not in found,"duplicate")
                    found[hex(a)]=dict(registry=file,row=row)
        check(found==hist,"exact historical rows")
        print("PASS eight historical records",BASE)
    return {int(k,16):v["row"] for k,v in hist.items()}


def old_stats(row,target):
    src=row["source"]
    body=Path(src["path"]).read_bytes()[src["offset"]:src["offset"]+src["length"]]
    check(sha(body)==src["body_sha256"] and row["target_body_sha256"]==sha(target),"historical bodies")
    rel=row["relocations"]
    fields=json.loads(Path(rel["path"]).read_bytes())
    for key in rel["pointer"]:
        fields=fields[key]
    result=bp.compare(body,target,fields)
    check(result["relocation_qualified"] and not result["raw_equal"], "previous masks")
    return body,fields,result


def flips(buf,target):
    check(buf==target,"control baseline")
    for n in range(len(buf)):
        mutated=bytearray(buf)
        mutated[n]^=1
        check(mutated!=target,"corrupt byte")
    return len(buf)


def frame(img,a,source,cies,checks):
    f=img.frame(a)
    compiler={k:(bytes.fromhex(v) if k in ("lsda","cie","cfa") and v is not None else v)
              for k,v in source.items()}
    if compiler["types"] is not None:
        compiler["types"]=tuple(compiler["types"])
    check(not u.differences(compiler,f),("CFI",hex(a)))
    # Known .eh_frame and table slots anchor this byte comparison. No placement credit.
    loc,q,table=f["fde"],f["cie_va"],f["lsda_va"]
    cfa=bytearray(compiler["cfa"])
    cie=bytearray(compiler["cie"])
    if table:
        slot=img.cies[q]["personality_slot"]
        check(slot and compiler["personality"]=="rust_eh_personality" and
              cie[19:23]==bytes(4) and cfa[:5]==b"\x04"+bytes(4),"Rust zPLR frame")
        struct.pack_into("<i",cie,19,slot-q-19)
        struct.pack_into("<i",cfa,1,table-loc-17)
        data=compiler["lsda"]
        off=img._offset(".gcc_except_table",table)
        checks["lsda_flips"]+=flips(data,img.data[off:off+len(data)])
    else:
        check(compiler["personality"] is None and compiler["lsda"] is None,"simple Rust CIE")
        data=b""
    if q not in cies:
        cies[q]=cie.hex()
        checks["cie_flips"]+=flips(cie,img._record_bytes(q))
    check(cies[q]==cie.hex(),"shared CIE")
    raw=struct.pack("<IIiI",len(cfa)+12,loc+4-q,a-loc-8,compiler["range"])+cfa
    checks["fde_flips"]+=flips(raw,img._record_bytes(loc))
    return dict(cie=q,fde=loc,extent=compiler["range"],bytes=raw.hex(),lsda=table,
                lsda_bytes=len(data),personality=compiler["personality"],differences=[])


def alternatives(img,z,projection):
    d={r["start"]:{f["offset"]:f["value"] for f in r["fields"]} for r in projection["records"]}
    changes=[]
    def attempt(a,note,edits):
        obj=z[SUBJECTS[a]]
        p=d[a].copy()
        for k,x in edits.items():
            check(p[k]!=x,(note,k))
            p[k]=x
        alternate=link(a,obj,p)
        actual=img.body(a,len(alternate))
        stats=bp.compare(alternate,actual,[])
        check(not stats["raw_equal"],"accepted "+note)
        changes.append(dict(start=a,note=note,edits=edits,sha256=sha(alternate),
                            different=stats["raw_difference_offsets"]))
    other=projection["other_family"]
    family=next(f for f in projection["families"] if f["bridge"]!=BR)
    attempt(CB,"upper stream bridge",{132:family["bridge"]})
    attempt(BR,"upper scheduler",{495:other["scheduler"]})
    split=projection["splits"]["choices"]
    attempt(BR,"equal split string, wrong copy",{528:d[BR][553]})
    attempt(BR,"reverse split paths",{535:d[BR][560],560:d[BR][535]})
    for k,choice in zip((535,560),split,strict=True):
        for loc in choice["locations"]:
            if loc!=d[BR][k]:
                attempt(BR,"same path and line, different Location",{k:loc})
    attempt(INWORKER,"wrong worker offset",{15:d[INWORKER][15]+8})
    attempt(INWORKER,"outer join in place of inner",{81:projection["families"][0]["outer"]})
    for k in (116,124,160):
        attempt(INWORKER,"opposite scheduling family",{k:other["scheduler_bindings"][str(k)]})
    for k in (264,496,731,946):
        attempt(JOIN,"other stream job",{k:other["join_bindings"][str(k)]})
    for location in projection["joins"]["alternatives"]:
        attempt(JOIN,"shared source line in a different CGU",{841:location})
    attempt(JOIN,"wrong thread local",{898:d[JOIN][906],906:d[JOIN][898]})
    attempt(JOIN,"outer cleanup",{946:next(f["cleanup"] for f in projection["families"] if f["bridge"]==BR)})
    attempt(FOLDER,"shared drop at assignment",{220:SHARED})
    for a in (LOCAL,SHARED):
        attempt(a,"local recursive copy",{142:LOCAL,269:LOCAL})
        attempt(a,"equivalent lower writer",{61:projection["cleanup"]["other_writer"]})
    alt=next(r for r in projection["cleanup"]["adjacent"] if r["error"]!=d[WRITER][223])
    attempt(WRITER,"same literal inside lower WriteZero",{208:alt["message"]})
    attempt(WRITER,"same-size io::Error drop",{223:alt["error"]})
    return changes


def failures(img,profiles):
    rows=[]
    for profile,n,dest in (("fields",86,CB),("a",111,CB),("linked",1023,caller.PARENT),
                           ("linked",174,INWORKER),("linked",366,LOCAL),("b14",542,BR),
                           ("obj13",575,BR),("obj14",568,WRITER),("direct",350,WRITER)):
        obj=pick(profiles[profile],n)
        length=1314 if dest==caller.PARENT else img.fdes[dest]["end"]-dest
        row=dict(profile=profile,candidate=n,subject=dest,target=length,
                 body_sha256=sha(bytes.fromhex(obj["body"])))
        if n==length:
            alt=bp.compare(bytes.fromhex(obj["body"]),img.body(dest,n),obj["fields"])
            check(len(alt["non_relocation_difference_offsets"])==107,"13-CGU dissent")
            row["stats"]=alt
        rows.append(row)
    return rows



def exterior(plan,z):
    # Change exterior evidence while keeping every held text range and frame unavailable.
    v=pred.View(0)
    e={}
    m,h,p,x,y=pred.anchor_graph(v,z,e)
    cleanup=plan["incoming"]["selected"]
    getter,reg=[plan["incoming"]["upper_bindings"][k] for k in ("34","56")]
    results=[]
    base=v.base[".text"]
    def reject(owner,k,address,check_it,note):
        orig=v.ref(owner,k)
        start=owner-base+k
        area=v.parts[".text"]
        old=area[start:start+4]
        check(owner in v.sizes and address!=orig,"perturbation")
        v.cache.clear()
        struct.pack_into("<i",area,start,address-owner-k-4)
        try:
            check_it()
        except ValueError as exc:
            reason=str(exc)
        else:
            raise ValueError(("accepted witness change",note))
        finally:
            area[start:start+4]=old
            v.cache.clear()
        check(v.ref(owner,k)==orig,"restore")
        results.append(dict(owner=owner,offset=k,original=orig,changed=address,name=note,reason=reason))

    def families():
        pred.anchor_graph(v,z,{})
    for role,k,wrong in [("inline",100,p["bridge"]),("queued",118,p["bridge"]),
                         ("outer",264,p["queued"]),("outer",750,p["inline"]),
                         ("outer",499,p["bridge"])]:
        reject(h[role],k,wrong,families,"outer graph "+role)
    for role,k,j in (("cold",86,97),("cross",116,94)):
        reject(h[role][0],k,p[role][1],families,"redirect "+role+" job")
        reject(h[role][1],j,p["outer"],families,"redirect "+role+" join")
    near=plan["joins"]["neighbors"][0]
    reject(near["join"],1108,x[841],lambda:pred.joins(v,z,{},h,p,x,y,reg,cleanup),"source alias")
    for chosen in plan["splits"]["choices"]:
        msg,loc,panic=chosen["selected"]
        witness=next(r for r in plan["splits"]["observations"] if r["location"]==loc)
        alias=next(loc2 for loc2 in chosen["locations"] if loc!=loc2)
        reject(witness["owner"],witness["offset"]-11,alias,lambda:pred.split_sites(v,{},getter,reg),
               "equal Location, different copy")
    neighbor=next(r for r in plan["cleanup"]["adjacent"] if r["start"]<WRITER and r["error"] in v.sizes
                  and v.ordered[v.ordered.index(r["start"])+1]==WRITER)
    peer=next(r for r in plan["cleanup"]["adjacent"] if r["error"]!=neighbor["error"])
    for k,tag in ((189,"error"),(284,"message")):
        reject(neighbor["start"],k,peer[tag],lambda:pred.cleanup(v,z,{},m),"buffered "+tag)
    groups=[]
    for a,n in [(0x41ae280,2),(0x41ad070,5)]:
        edges=[[off,ref] for off,ref in v.refs(a).items() if ref in (LOCAL,SHARED)]
        check(len(edges)==n and all(ref==LOCAL for off,ref in edges),"ordinary local child drops")
        groups.append(dict(owner=a,bindings=edges))
    return dict(changes=results,ordinary_group_checks=groups)



def compare(records,files):
    profiles=read_models()
    z,_=graph(profiles)
    img=u.load_target()
    plan=json.loads(files["prediction.json"])
    text=files["placed.bin"]
    checks=Counter()
    totals=Counter()
    out,cies=[],{}
    old_offsets={}
    for row in plan["records"]:
        a,n,i=row["start"],row["length"],row["source_offset"]
        role=SUBJECTS[a]
        actual=img.body(a,n)
        source=text[i:i+n]
        prior=records[a]
        check(prior["start"]==a and prior["end"]==a+n==img.fdes[a]["end"] and
              prior["target"]=="node115" and role==row["role"], "identity and FDE")
        check(sha(source)==row["sha256"]==prior["target_body_sha256"],"complete match")
        obj=z[role]
        old,fields,before=old_stats(prior,actual)
        old_offsets[a]={f["offset"] for f in fields}
        first=prior
        while first.get("prior_candidate"):
            first=first["prior_candidate"]
        initial,initial_fields,original=old_stats(first,actual)
        check(initial==bytes.fromhex(obj["body"]),"identical rebuilt compiler body")
        ids=lambda fs:[(f["offset"],f["kind"],f["addend"]) for f in fs]
        check(ids(initial_fields)==ids(obj["fields"])==ids(row["fields"]),"all compiler fields")
        stats=bp.compare(source,actual,[])
        check(stats["raw_equal"] and not stats["relocation_bytes"],"unmasked bytes")
        measured=[]
        for f in row["fields"]:
            k=f["offset"]
            observed=word(actual,k)
            if f["kind"] not in (22,23):
                observed+=a+k-f["addend"]
            check(observed==f["value"],("disagrees",hex(a),k))
            totals["kind_"+str(f["kind"])]+=1
            measured.append(dict(f,observed=observed,masked_before=k in old_offsets[a]))
            for bit in range(32):
                mutated=bytearray(source)
                mutated[k+bit//8]^=(1<<(bit%8))
                check(not bp.compare(mutated,actual,[])["raw_equal"],"bad field")
                checks["operand_bit_flips"]+=1
        checks["text_flips"]+=flips(source,actual)
        fr=frame(img,a,obj["frame"],cies,checks)
        totals.update(bodies=1,bytes=n,prior_equal=before["raw_equal_bytes"],
                      first_equal=original["raw_equal_bytes"],unmasked_equal=stats["raw_equal_bytes"],
                      compiler_fields=len(measured),remaining_masks=stats["relocation_bytes"],
                      prior_fields=len(fields),prior_masks=before["relocation_bytes"],
                      fde_bytes=len(bytes.fromhex(fr["bytes"])),lsda_bytes=fr["lsda_bytes"])
        out.append(dict(id=prior["id"],start=a,end=a+n,length=n,role=role,
                        source_offset=i,source_body_sha256=sha(source),target_body_sha256=sha(actual),
                        prior=before,original=original,final=stats,fields=measured,unwind=fr))
        print("PASS",hex(a),role,n,"prior_equal",before["raw_equal_bytes"],
              "placed",stats["raw_equal_bytes"],"fields",len(fields),"/",len(measured))
    negatives=alternatives(img,z,plan)
    controls=failures(img,profiles)
    for change in negatives:
        a=change["start"]
        obj=z[SUBJECTS[a]]
        edits=next({f["offset"]:f["value"] for f in r["fields"]} for r in plan["records"] if r["start"]==a)
        edits.update(change["edits"])
        bad=link(a,obj,edits)
        old,fs,_=old_stats(records[a],img.body(a,len(bad)))
        check(bp.compare(old,bad,fs)["relocation_qualified"],"old masks accepted control")
        change["prior_qualified"]=True
    outside=exterior(plan,z)
    checks["exterior_changes"]=len(outside["changes"])
    checks["wrong_placements"]=len(negatives)
    checks["profile_failures"]=len(controls)
    checks["masked_placements"]=sum(set(c["edits"])<=old_offsets[c["start"]] for c in negatives)
    totals["cie_bytes"]=sum(len(bytes.fromhex(x)) for x in cies.values())
    check(totals["bytes"]==totals["unmasked_equal"]==3272 and totals["compiler_fields"]==81
          and totals["prior_fields"]==62 and totals["prior_masks"]==251 and
          totals["prior_equal"]==3032 and totals["bodies"]==8 and totals["first_equal"]==2956 and
          totals["fde_bytes"]==672 and totals["lsda_bytes"]==213,"population")
    print("PASS totals",dict(totals))
    print("PASS rejection controls",dict(checks))
    result=dict(target_sha256=NODE,base=BASE,objects_sha256=sha((HERE/"objects.json").read_bytes()),
                totals=totals,pins=PINS,records=out,cies=cies)
    return {"comparison.json":dump(result),"controls.json":dump(dict(totals=checks,edits=negatives,
                                                                         profile_misses=controls,exterior=outside))}


def propose(prev,out,files):
    rows=[]
    for rec in json.loads(files["comparison.json"])["records"]:
        old=prev[rec["start"]]
        source=dict(encoding="binary",path=PREFIX+"placed.bin",length=rec["length"],
                    offset=rec["source_offset"],body_sha256=rec["source_body_sha256"])
        kind="Rust 1.95.0 post-ThinLTO ET_REL, placed by Locus worker graph and exterior peer roles"
        boundary=("Complete #115 FDE, Rust STT_FUNC, CFI and LSDA where present. "
                  "All eight bodies withheld together for placement.")
        row=dict(old,prior_candidate=old,evidence=PREFIX+"comparison.json",source=source,
                 source_kind=kind,boundary_basis=boundary)
        del row["relocations"]
        rows.append(row)
    pins={PREFIX+n:sha(data) for n,data in files.items()}
    for n in ("objects.json","previous.json","registry.json","BUILD.sha256","INPUTS.sha256"):
        pins[PREFIX+n]=sha((HERE/n).read_bytes())
    payload=dump(dict(windows=rows,data_windows=[],evidence_sha256=pins))
    out.write_bytes(payload)
    print("PASS proposal",len(rows),sha(payload))


def main():
    parser=argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--export",type=Path)
    parser.add_argument("--propose",type=Path)
    parser.add_argument("--history",action="store_true",help="read d4566b0aaf source registries via git show")
    args=parser.parse_args()
    print("Linux x86-64 #115",NODE)
    files=predict()
    files["caller.json"]=caller.replay()
    for name,pin in PINS.items():
        check(sha((HERE/name).read_bytes())==pin,name)
        if name in files:
            check(sha(files[name])==pin,"forecast "+name)
    print("PASS full-text and FDE exclusion, 0x00 and 0xcc",PINS["placed.bin"])
    print("PASS separate callback shape and reference tests",PINS["caller.json"])
    old=previous(args.history)
    results=compare(old,files)
    for name,blob in results.items():
        if args.export:
            args.export.mkdir(parents=True,exist_ok=True)
            (args.export/name).write_bytes(blob)
        else:
            check((HERE/name).read_bytes()==blob,name)
        print("EXPORT" if args.export else "PASS",name,sha(blob))
    if args.propose:
        propose(old,args.propose,{**files,**results})


if __name__=="__main__":
    main()

