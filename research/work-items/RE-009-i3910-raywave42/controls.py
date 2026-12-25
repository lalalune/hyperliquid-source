"""Pressure-test the frozen choices independently of compiler extraction and registration."""
from collections import Counter
from pathlib import Path
import sys

from hidden import check,load,one,View
from population import inputs,discover
from leaves import pairings
from peers import unanimous
from twin import pair_inputs,indirect
from verify import sealed,propose,place,read_source


def reject(f,label):
    try:
        f()
    except ValueError:
        return
    raise ValueError(label+" accepted")


def main(path):
    sealed()
    models,subjects=inputs(path)
    v=View({a:len(m["body"])//2 for a,(k,m,off) in subjects.items()},0xcc)
    tables,anchors,peers,groups,conflicts=discover(v,models,subjects)
    ext,report,forecast=map(load,("exterior.json","comparison.json","forecast.json"))
    proposals=propose(report,load("previous.json"))
    filters=Counter()
    observed=set()
    choices=Counter()
    for old,row,pred,new in zip(load("previous.json"),report["records"],forecast["records"],proposals["windows"],strict=True):
        a=row["start"]
        for key in ("id","start","end","target","target_body_sha256","component"):
            check(new[key]==old[key],"reassigned claim")
        check(new["prior_candidate"]==old and new["component"]=="abci","missing prior or owner")
        check(new["source"]["offset"]==row["source_offset"] and bool(row["relocations"])==("relocations" in new),"proposal")
        if row["relocations"]:
            i=new["relocations"]["pointer"][1]
            check(report["records"][i]==row,"mask pointer")
        for start,size in ((a-1,2),(a,1),(row["end"]-1,2)):
            reject(lambda:v.at(start,size),"text leak")
            filters["read overlapping omitted region"]+=1
        oldsrc=read_source(old["source"])
        plans=pred["fields"]
        masks=[{k:f[k] for k in ("offset","addend","kind")}|dict(width=4) for f in plans]
        reject(lambda:place(oldsrc,a,masks[:-1],plans),"short mask")
        filters["short mask"]+=1
        for i,(field,obs) in enumerate(zip(plans,row["fields"],strict=True)):
            check(field["offset"]==obs["offset"],"row offset")
            if field["role"].startswith("leaf"):
                observed.add(obs["observed"])
            if field["target"] is not None:
                other=plans.copy()
                other[i]=dict(field,target=field["target"]+1)
                reject(lambda:place(oldsrc,a,masks,other),"shifted prediction")
                filters["shifted prediction"]+=1
                check(obs["observed"]==field["target"],"matched field")
            else:
                check(obs["observed"] in field["candidates"],"missed disjunction")
                choices["masked choices"]+=1
                if len(field.get("terminal",[]))==1:
                    terminal=[indirect(v,x) for x in tables[obs["observed"]][2:4]]
                    check(terminal==field["terminal"][0]==[0x141b9b0,0x141a020],"terminal dissent")
                    choices["same terminal across layouts"]+=1
    free=set(ext["leaves"]["free"])
    check(free<=observed,"retention counterexample")
    domains={int(t):[tuple(p) for p in opts] for t,opts in ext["leaves"]["domains"].items()}
    for t in sorted(free):
        reject(lambda:pairings({**domains,t:[]}),"deleted descriptor")
        filters["deleted descriptor binding set"]+=1
    reject(lambda:pairings({1:[(1,1)],2:[(1,1)]}),"colliding assignments")
    filters["collision"]+=1
    required,possible=pairings({1:[(1,1),(2,1)],2:[(1,1),(2,1)]})
    check(not required and all(len(x)==2 for x in possible.values()),"order tie")
    filters["ambiguous two-way assignment retained"]+=1
    check(unanimous([1,1,2]) is None,"majority accepted")
    filters["non-unanimous despite majority"]+=1
    for base,p,x,q,y in pair_inputs(v,tables):
        altered={**tables,y:(tables[y][0]+8,*tables[y][1:])}
        reject(lambda:pair_inputs(v,altered),"wrong companion receiver")
        filters["different paired receiver layout"]+=1
    plan=load("objects.json")
    check(not conflicts and sum(len(m) for m in plan.values())==43,"model count")
    check((filters["shifted prediction"],choices["masked choices"],choices["same terminal across layouts"])
          ==(243,41,25),"coverage")
    print("controls",dict(filters))
    print("abstentions",dict(choices))
    print("retained tables with measured incoming leaf",len(free&observed),"of",len(free))
    print("unchanged owners, bounds, target identities and complete prior chains",len(proposals["windows"]))


if __name__=="__main__":
    main(Path(sys.argv[1]))
