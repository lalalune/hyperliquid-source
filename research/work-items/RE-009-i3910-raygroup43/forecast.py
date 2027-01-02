"""Freeze code and external relationships before any history or subject bytes."""
import argparse
from copy import deepcopy
import gc

from mask import DIGEST,Mask,check,data,save,sha
from graph import classify,discover,nonrecursive,placement
from choice import assess


def rejects(call,*args):
    try:
        call(*args)
    except ValueError:
        return
    raise ValueError("unexpectedly accepted control")


def run(fill):
    v=Mask(fill)
    for a,n in v.excluded.items():
        check(a not in v.sizes,"leaked frame")
        for x in (a,a+n-1,a-1):
            rejects(v.at,x,2)
    subjects,plan=placement(v)
    graph=plan["graph"]
    local,shared=plan["local"],plan["shared"]
    check(len(graph)==4 and not plan["generic_matches"],"candidate population")
    for side,which,d in ((local,0,local),(local,1,local),(shared,0,local),(shared,1,local)):
        bad=deepcopy(graph)
        bad[side]["children"][which]=d
        rejects(nonrecursive,bad)
    bad=deepcopy(graph)
    bad[local]["children"]=[local,local]
    rejects(nonrecursive,bad)
    bad=deepcopy(graph)
    bad[local]["other"].pop()
    rejects(nonrecursive,bad)
    bad=deepcopy(graph)
    bad[0]=bad[local]
    rejects(nonrecursive,bad)

    tables,refs,users=discover(v,subjects,graph)
    used,separate,decide,stats=classify(tables,subjects,users)
    check(len(users)==711 and stats["unique_tables"]==997 and len(tables)==2662,"exterior")
    inference=assess(v,tables,subjects,refs,users,used,separate,decide)
    for row in inference["orphan_methods"]:
        l,r=row["separate"]
        check(not decide([l,[]]) and not decide([[],r]),"single-side abstention")
    proof=dict(target_sha256=DIGEST,hidden=v.hidden,exterior_fdes=len(v.sizes),
               incoming={pc:refs[pc] for pc in sorted(set(v.excluded)|set(graph))},
               table_count=len(tables),users=users,tables={t:tables[t] for t in used},
               stats=stats,inference=inference,controls=dict(invalid_text_reads=3*len(v.excluded),
               mutation_graph=7,single_sided_orphan=4))
    return dict(plan,target_sha256=DIGEST),proof


if __name__=="__main__":
    ap=argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--write",action="store_true")
    args=ap.parse_args()
    plan,proof=run(0)
    gc.collect()
    second=run(0xcc)
    check((plan,proof)==second,"forecast changed under redaction")
    print("24 omitted functions, fills 00 cc, identical records")
    print("drop alternatives",[(hex(k),[hex(q) for q in v["children"]]) for k,v in plan["graph"].items()])
    print("drop selected",hex(plan["local"]),"shared",hex(plan["shared"]))
    print("helper users",len(proof["users"]),"table classes",proof["stats"]["leave_one_caller"])
    print("leave-one-table-out",[c["counts"] for c in proof["stats"]["controls"]])
    print("conditional helper",hex(proof["inference"]["model"]["joint_group"]))
    print("transition control",proof["inference"]["visible_transitions"])
    print("controls",proof["controls"])
    for name,value in (("forecast.json",plan),("relations.json",proof)):
        print(save(name,value,args.write),name)
