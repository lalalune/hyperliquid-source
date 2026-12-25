"""Record consequences of relaxing ordering and conflating nominal identities."""
import argparse
from collections import Counter
from itertools import permutations
import json
from pathlib import Path
import sys

from forecast import HERE,RAY,write_or_verify
from cohort import walk
from writers import FIELDS,KEY_WRITERS,witness
from hidden import View,load,check,sha
from population import catalogue
from twin import equivalent


def rejected(test,why):
    try:
        test()
    except (ValueError,IndexError):
        return
    raise ValueError("accepted "+why)


def trial():
    forecast=json.loads((HERE/"forecast.json").read_bytes())
    prior=json.loads((HERE/"exterior.json").read_bytes())
    comparison=json.loads((HERE/"comparison.json").read_bytes())
    sizes={q["start"]:q["size"] for q in load("queries.json")}
    v=View(sizes,0xa5)
    tables=catalogue(v,sizes)
    controls=Counter()
    roots=(0x2b7f5b0,0x54423c0)
    evidence=prior["writers"]["fields"]
    for root,idx,off,key,route in FIELDS:
        rejected(lambda:witness(v,tables,roots,(root,idx,off+1,key,route)),"bad receiver")
        rejected(lambda:witness(v,tables,roots,(root,idx,off,"!"+key[1:],route)),"changed name")
        rejected(lambda:witness(v,tables,roots,(root,idx,off,key,route[:-1]+[route[-1]+1])),"call interior")
        controls.update(dict(changed_receiver=1,changed_literal=1,changed_call=1))
    q=evidence["qus"]
    call=q["edges"][0][0]
    src=[i for i in v.code(q["writer"][0]) if call-32<=i.address<call and i.op_str=="r8, [r15 + 0xb78]"]
    check(len(src)==1,"Locus qus address")
    helper={}
    for pair in KEY_WRITERS:
        for p in pair:
            h,omitted=equivalent(v,p)
            helper[p]=dict(size=v.sizes[p],raw=sha(v.at(p,v.sizes[p])),normalized=h,omitted=omitted)
    check(len({r["raw"] for r in helper.values()})==4 and
          len({r["normalized"] for r in helper.values()})==1,"serializer sharing")
    actual={(r["start"],f["offset"]):f["observed"] for r in comparison["records"] for f in r["fields"]}
    plans={(r["start"],r["offset"]):r for r in forecast["records"]}
    check(set(actual)==set(plans),"subject fields")
    results=[]
    for g in prior["groups"]:
        fixed=[(p,k,[plans[p,k]["target"]] if (p,k) in plans else d) for p,k,d in g["slots"]]
        count,allowed=walk(fixed,g["required"])
        check(count,"simultaneous predictions infeasible")
        forced=[(p,k) for p,k,d in fixed if (p,k) in plans and len(plans[p,k]["ordered"])==1]
        for key in forced:
            check(len(plans[key]["drop_one_requirement"])>1,"optional-coverage sensitivity")
        results.append(dict(length=g["length"],paths_after_predictions=count,
                            one_requirement_removal_can_reopen=forced))
    # Score alternate key roles only after the original mapping is fixed.
    fields=forecast["records"]
    maps=[r for r in fields if "map-role" in r["proof"]]
    aliases=prior["writers"]["classes"]
    scores=[]
    for mapping in permutations(sorted(aliases)):
        alt=dict(zip(sorted(aliases),mapping))
        outcomes=[]
        for r in maps:
            d=aliases[alt[r["role"]]]
            outcomes.append([r["name"],d,d in r["ordered"],d==actual[r["start"],r["offset"]]])
        scores.append(dict(remap=alt,results=outcomes,hits=sum(f[-1] for f in outcomes)))
    check(len(scores)==24 and sum(r["hits"]==12 for r in scores)==1,"nonunique role mapping")
    broad=[r["name"] for r in maps if aliases["user"]==actual[r["start"],r["offset"]]]
    flipped=[]
    for r in fields:
        if r["proof"]=="paired-writers":
            alt,=set(r["choices"])-{r["target"]}
            check(alt!=actual[r["start"],r["offset"]],"reversed writer survived")
            flipped.append([r["name"],r["offset"],alt])
    print("joint ordered paths",[(hex(z["length"]),z["paths_after_predictions"]) for z in results])
    print("reopened by relaxing one rank",sum(len(z["one_requirement_removal_can_reopen"]) for z in results))
    print("nominal map assignments by number of matches",dict(sorted(Counter(s["hits"] for s in scores).items())))
    print("uniform user",len(broad),"of",len(maps),broad)
    print("opposite paired writer",0,"of",len(flipped))
    print("serializer helpers",len(helper),"distinct raw, one normalized")
    print("disjoint controls",dict(controls))
    return dict(sha256=forecast["sha256"],conditional=results,controls=controls,serializer_helpers=helper,
                alternate_roles=scores,uniform_user_hits=broad,reversed_writer_misses=flipped,
                qus_source=[src[0].address,src[0].bytes.hex(),src[0].op_str])


if __name__=="__main__":
    a=argparse.ArgumentParser()
    a.add_argument("--write",action="store_true")
    args=a.parse_args()
    write_or_verify("controls.json",trial(),args.write)
