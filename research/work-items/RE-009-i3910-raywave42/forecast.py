"""Predict once from the disjoint exterior. This process has no comparison or placement files as inputs."""
import argparse
from collections import Counter,defaultdict
from pathlib import Path
import struct
import sys

from hidden import View,P,check,one,save,sha,DIGEST
from population import discover,inputs,lane
from peers import derive
from leaves import solve,trace,extra_holdouts,matching
from twin import twin,indirect
from wrappers import active,predict


def insert(results,entries,why):
    for field,x in entries.items():
        if field in results:
            check(results[field][0]==x,"witness dissent")
            results[field][1].append(why)
        else:
            results[field]=(x,[why])


def choices(v,a,f,fam,m,peers,ctors,tables,proof):
    key=lane(fam,m,f)
    if key.startswith("leaf"):
        if a in proof["carriers"]:
            candidates=proof["carriers"][a]["by_cleanup"][f["offset"]]
        else:
            candidates=[t for t,d in tables.items() if d[:2]==tuple(f["leaf"][1:])]
        terminal=sorted({(indirect(v,tables[t][2]),indirect(v,tables[t][3])) for t in candidates})
        return dict(classification="layout",candidates=candidates,terminal=terminal)
    if key=="near_children":
        return dict(classification="three-child constructors",
                    candidates=sorted(t for t,n in ctors.items() if n==3))
    if key in ("far_visit","far_children"):
        slots={e[g["offset"]] for b,(k,n,e) in peers.items() for g in n["fields"]
               if lane(k,n,g)==key and n.get("receiver",[None])[0]==m["receiver"][0]}
        return dict(classification="far peers with this receiver width",candidates=sorted(slots))
    raise ValueError("unclassified "+key)


def forecast(v,models,subjects):
    tables,anchors,peers,groups,conflicts=discover(v,models,subjects)
    pred,log,ctors=derive(v,models,subjects,tables,anchors,peers,groups)
    probes,seen=active(v,models,tables,peers,groups)
    graph=v.incoming(set(tables)|{row["start"] for row in probes})
    proof,base,possible=solve(v,models,subjects,tables,anchors,peers,ctors,pred,graph)
    forced,remaining=trace(v,tables,proof,subjects,possible)
    extra=extra_holdouts(v,models,tables,anchors,peers,subjects,ctors,graph,proof)
    paired,bridges=twin(v,tables,subjects,peers,pred,proof)
    wrapped,owners=predict(v,subjects,anchors,tables,probes,graph)
    results={k:(x,[why]) for k,(x,why) in pred.items() if x is not None}
    single={(a,o):one(X) for a,details in proof["carriers"].items()
            for o,X in details["by_cleanup"].items() if len(X)==1}
    insert(results,single,"one compatible layout")
    insert(results,base,"necessary retained descriptor")
    insert(results,{k:x for k,x in forced.items() if k not in base},"owner destructor")
    insert(results,paired,"companion launcher")
    insert(results,wrapped,"unreferenced compiled child")
    rows=[]
    for a,(fam,m,offsets) in sorted(subjects.items()):
        fields=[]
        for f in m["fields"]:
            o=f["offset"]
            if o not in offsets:
                continue
            key=lane(fam,m,f)
            target,why=results.get((a,o),(None,[]))
            item=dict(offset=o,role=key,kind=f["kind"],addend=f["addend"],target=target,proof=why)
            if target is None:
                item.update(choices(v,a,f,fam,m,peers,ctors,tables,proof))
            else:
                item["predicted"]=struct.pack("<i",target+f["addend"]-a-o).hex()
            fields.append(item)
        rows.append(dict(start=a,anchors=anchors[a],family=fam,fields=fields))
    profile=dict(sha256=DIGEST,records=rows)
    used={t for x in rows for t in x["anchors"]}
    used.update(proof["free"])
    used.update(t for a,details in proof["carriers"].items() for o,X in details["by_cleanup"].items() for t in X)
    used.update(q for z in bridges["rows"] for q in [z["descriptor"]])
    external=dict(compiler_peers={p:[k,sha(bytes.fromhex(m["body"])),e] for p,(k,m,e) in peers.items()},
                  counts=dict(Counter(fam for fam,m,e in peers.values())),conflicts=conflicts,
                  candidate_table_count=len(tables),tables={t:tables[t] for t in sorted(used)},
                  incoming={t:graph[t] for t in sorted(used)},controls=extra,
                  witnesses=log,leaves=proof,companion=bridges,wrappers=owners,
                  bridge_models=probes,section_first_uses=seen)
    return profile,external


def check_sums(subjects,records,aux):
    fs=[f for r in records["records"] for f in r["fields"]]
    totals=Counter()
    for f in fs:
        for why in f["proof"]:
            totals[why]+=1
    missing=[f for f in fs if f["target"] is None]
    controls=aux["controls"]
    print(f"subject windows {len(subjects)}, bytes {sum(len(m['body'])//2 for k,m,o in subjects.values())}")
    print("matched exterior:",aux["counts"],"groups",len(aux["witnesses"]["groups"]),
          "candidate tables",aux["candidate_table_count"],"conflicts",len(aux["conflicts"]))
    print("peer leave-one-out",aux["witnesses"]["leave_one_out"])
    print("owner drop controls",len(aux["leaves"]["controls"]))
    print("extra leaf holdouts",dict(Counter(r["status"] for r in controls)),
          "predicted",sum(len(r.get("predicted",[])) for r in controls),
          "wrong",sum(len(r.get("wrong",[])) for r in controls))
    print("unreferenced tables",len(aux["leaves"]["free"]))
    print("paired callers",len(aux["companion"]["paths"]))
    print("overlapping witnesses",dict(totals))
    print("predicted",len(fs)-len(missing),"of",len(fs),"open",len(missing),
          "including",sum(len(f.get("terminal",[]))==1 for f in missing),"with singleton terminal pair")


if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("model_projection",type=Path)
    ap.add_argument("--write",action="store_true")
    par=ap.parse_args()
    models,subjects=inputs(par.model_projection)
    profile={a:len(m["body"])//2 for a,(k,m,offsets) in subjects.items()}
    reference=None
    for fill in (0x00,0xcc):
        v=View(profile,fill)
        for a,n in profile.items():
            check(a not in v.sizes and a not in v.starts,"FDE leakage")
            try:
                v.at(a,1)
            except ValueError:
                pass
            else:
                raise ValueError("subject text accessible")
        result=forecast(v,models,subjects)
        del v
        print(f"all bodies, alignment and FDEs withheld, fill {fill:02x}")
        if reference is None:
            reference=result
        else:
            check(reference==result,"fill dependence")
    rows,external=reference
    check_sums(subjects,rows,external)
    save("forecast.json",rows,par.write)
    save("exterior.json",external,par.write)
    for path in ("forecast.json","exterior.json"):
        print(sha((P/path).read_bytes()),path)
