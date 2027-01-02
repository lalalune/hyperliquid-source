"""Reveal and score all recorded choices, including the failed simple predictors."""
from argparse import ArgumentParser
from collections import Counter
from itertools import permutations
import json
import struct
import sys

from bounds import HERE,TARGET,DIGEST,check,one,word,sha,store,load
from forecast import FIRST
from external import positives,parse,single,separate
import unwind_compare_115 as unwind

SEAL={"bounds.json":FIRST,
      "witnesses.json":"3385980d186f9245e2d6f0023cf2a0ab92d6f053e02f5cfde219372ba2d3ff13",
      "forecast.json":"0394fe99a662b9784675904821b7936a9e428b506df0def315d99626349ce422",
      "external.json":"cd15ed6ffe2161077f5977a3e7d61b8753d26c50d198ecba295fda43d538aebf",
      "placements.json":"39276e4d979f1713957be0f21ef052d220af0b61520e538ff7a7ba70a3568d35"}


def sealed():
    for name,digest in SEAL.items():
        check(sha((HERE/name).read_bytes())==digest,"seal "+name)
    return [json.loads((HERE/k).read_bytes()) for k in SEAL]


def image(v,name,a,n):
    b=v._offset(name,a)
    return v.data[b:b+n]


def overlaps(q,report):
    # With all surplus covered, a placement has no unfilled bytes. Enumerate
    # every permutation separately from the dynamic program.
    records=report["records"]
    blocked={a:len(report["types"][label])//2 for a,label in report["positive"]}
    check(sum(blocked.values())==q["spare"],"unexpected residual gap")
    placements=[]
    for order in permutations(range(len(records))):
        cur=q["begin"]
        addrs=[None]*len(order)
        for i in order:
            while cur in blocked:
                cur+=blocked[cur]
            size=records[i]["size"]
            if any(cur<=b<cur+size for b in blocked):
                break
            addrs[i]=cur
            cur+=size
        else:
            while cur in blocked:
                cur+=blocked[cur]
            check(cur==q["end"],"incomplete permutation")
            placements.append(dict(order=order,addresses=addrs))
    check(len(placements)==report["arbitrary_order"],"DP/permutation disagreement")
    return placements


def reject_byte_changes(actual,predicted):
    check(actual==predicted,"changed record")
    trial=bytearray(predicted)
    for i in range(len(trial)):
        trial[i]^=1
        check(trial!=actual,"mutant accepted")
        trial[i]^=1
    return len(trial)


def score():
    q,seeds,partial,external,report=sealed()
    check(q["target_sha256"]==report["target_sha256"]==DIGEST,"target")
    controls=Counter()
    stats=Counter()
    scored=[]
    permutations_out=overlaps(q,report)
    # The first verification of raw LSDA addresses is here, after freezing.
    t=unwind.load_target()
    check(sha(t.data)==DIGEST,"artifact")
    # Show that the positive sets can be obtained with all pointer words
    # and all redaction metadata discarded. No redaction boundaries leak.
    check(json.loads(json.dumps(positives(q,False)))==external,"projection affected positives")
    ex=t.secs[".gcc_except_table"]
    section=image(t,".gcc_except_table",ex["address"],ex["size"])
    direct=[]
    for name,x in q["seeds"].items():
        b=bytes.fromhex(x)
        i=section.find(b)
        while i>=0:
            if i%4==0:
                direct.append([ex["address"]+i,name])
            i=section.find(b,i+1)
    check(sorted(direct)==seeds,"blind seed inventory")
    # Reproduce the positive list by a pointer-free sparse lookup of physical
    # exterior witnesses. Never require knowledge of an omitted region.
    externals=[(z["address"],bytes.fromhex(z["raw"])) for z in external]
    for a,b in externals:
        check(image(t,".gcc_except_table",a,len(b))==b,"external witness")
        check(single(parse(b,0)[1]["sites"]),"one cleanup witness")
        controls["external_byte"]+=reject_byte_changes(image(t,".gcc_except_table",a,len(b)),b)
    old=load("positions.json")
    code=load("forecast.json")
    for i,r in enumerate(report["records"]):
        a,fr,x=r["start"],r["fde"],r["address"]
        before=old["rows"][str(a)]
        check(before["predicted"]==r["zeroed"] and before["lsda_gap"]==4,"prior frame")
        obj=one(z for z in code["records"] if z["start"]==a)
        body=t.body(a,obj["size"])
        check(body.hex()==obj["predicted"],"prior text result")
        native=t.frame(a)
        fde=t._record_bytes(native["fde"])
        measured=native["fde"]+17+word(fde,17)
        check(measured==native["lsda_va"]==x and fr==native["fde"] and
              native["cie_va"]==q["cie"] and native["range"]==len(body),"wrong interval")
        check(x in partial["records"][i]["choices"],"first filtered alternatives")
        check(native["lsda"].hex()==r["lsda"][:2*r["parsed"]],"parsed LSDA")
        lsda=image(t,".gcc_except_table",x,r["size"])
        hdr=image(t,".eh_frame_hdr",r["index"],8)
        for key,actual,k in (("header",hdr,"header"),("fde",fde,"predicted"),("lsda",lsda,"lsda")):
            controls[key+"_byte"]+=reject_byte_changes(actual,bytes.fromhex(r[k]))
        check(all(a0+len(raw)<=x or a0>=x+len(lsda) for a0,raw in externals),"overlapping witness")
        check(not single(native["sites"]),"nonparticipant shape collision")
        for j in range(32):
            m=bytearray(fde)
            m[17+j//8]^=1<<(j%8)
            check(fr+17+word(m,17)!=x,"pointer bit accepted")
            controls["pointer_bit"]+=1
        alternatives=sorted({v[i] for v in q["contiguous"]})
        for other in alternatives:
            if other!=x:
                check(struct.pack("<i",other-fr-17)!=fde[17:21],"shifted LSDA matched")
                controls["wrong_aligned_pointer"]+=1
        orig=bytes.fromhex(before["predicted"])
        diff=[j for j in range(len(fde)) if orig[j]!=fde[j]]
        check(diff==[17,18,19,20],"predecessor difference")
        stats.update(dict(bodies=1,code_bytes=len(body),index_bytes=len(hdr),fde_bytes=len(fde),
                          previously_unresolved=len(diff),parsed_lsda=r["parsed"],lsda_bytes=len(lsda),
                          sites=len(native["sites"])))
        scored.append(dict(start=a,size=len(body),observed_fde=fr,observed_lsda=measured,forecast=x,
                           frame_hex=fde.hex(),lsda_hex=lsda.hex(),index_hex=hdr.hex(),differences=[],
                           pointer_bytes=fde[17:21].hex(),prior_differences=diff,
                           alternatives=alternatives,sites=native["sites"]))
    observed=[x["observed_lsda"] for x in scored]
    def hits(layout):
        return sum(x==y for x,y in zip(layout,observed,strict=True))
    for item in permutations_out:
        item["hits"]=hits(item["addresses"])
    check(sum(row["hits"]==8 for row in permutations_out)==1,"nonunique match")
    simple={k:hits(v) for k,v in q["predictions"].items()}
    other=[hits(row) for row in q["contiguous"]]
    observed_order=[r["start"] for r in report["records"]]
    for name,items in q["compiler_orders"].items():
        check(items[:8]!=observed_order,"local profile unexpectedly predicts order")
    check(stats==dict(bodies=8,code_bytes=7355,index_bytes=64,fde_bytes=668,previously_unresolved=32,
                      parsed_lsda=568,lsda_bytes=580,sites=96),"coverage")
    return dict(target_sha256=DIGEST,seal=SEAL,summary=stats,controls=controls,
                contiguous_hits=other,simple_hits=simple,permutations=permutations_out,records=scored)


if __name__=="__main__":
    ap=ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    report=score()
    for r in report["records"]:
        print(hex(r["start"]),hex(r["observed_fde"]),hex(r["observed_lsda"]),r["pointer_bytes"],"equal")
    print("simple matches",report["simple_hits"])
    print("matches for every contiguous layout",dict(sorted(Counter(report["contiguous_hits"]).items())))
    print("matches by compatible permutation",dict(sorted(Counter(row["hits"] for row in report["permutations"]).items())))
    print(dict(report["summary"]))
    print(dict(report["controls"]))
    store("comparison.json",report,args.write)
