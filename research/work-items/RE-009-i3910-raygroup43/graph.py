"""Forecast input: compiler records and disjoint code, including companion callers."""
from collections import defaultdict,Counter
import struct

from mask import (HIDDEN_CALLERS,Mask,at_target,catalogue,check,indirect,leaves,
                  load,one,pair_inputs,sha,word)


def nonrecursive(graph):
    # Each object reference to Option<Node> from the helpers names their
    # local definition. Each recursive site within that definition names
    # the distinct, self-recursive ThinLTO definition in another CGU.
    possible=[]
    for local,r in graph.items():
        q=r["children"]
        if len(set(q))!=1 or q[0] not in graph or q[0]==local:
            continue
        shared=q[0]
        s=graph[shared]
        if (s["children"]==[shared,shared] and r["other"]==s["other"]):
            possible.append((local,shared))
    return one(possible)


def placement(v):
    baseline=load("objects.json")
    typed=load("payload.json")
    models=baseline["models"]
    by_size={len(m["body"])//2:i for i,m in enumerate(models)}
    check(len(by_size)==len(models)==20,"non-unique model lengths")
    subjects={a:models[by_size[n]] for a,n in sorted(v.sub.items())}
    helpers={}
    drops={}
    for name,record in typed.items():
        if "drop_in_place" in name:
            drops[name]=record
        else:
            i=by_size[len(record["body"])//2]
            m=models[i]
            check(m["payload"]=="large" and m["body"]==record["body"],"payload affected code")
            check([(f["offset"],f["kind"],f["addend"]) for f in m["fields"]]==
                  [(o,k,d) for o,s,k,d in record["fields"]],"payload relocation positions")
            helpers[i]=name
    local=one(k for k in drops if ".llvm." not in k)
    shared=one(k for k in drops if k.startswith(local+".llvm."))
    template=drops[local]
    check(drops[shared]["translation_unit"]!=template["translation_unit"],"shared object")
    check(drops[shared]["body"]==template["body"],"recursive template drift")
    for name in (local,shared):
        record=drops[name]
        recursive=[s.removeprefix(".text.") for o,s,k,d in record["fields"] if "drop_in_place" in s]
        check(recursive==[shared,shared],"local/shared object graph")
    emitted=[]
    for i,name in sorted(helpers.items()):
        obj=typed[name]
        m=models[i]
        if not 2<=m["count"]<=9:
            continue
        check(obj["translation_unit"]==template["translation_unit"],"local definition linkage")
        for f,(o,s,k,d) in zip(m["fields"],obj["fields"],strict=True):
            expect=local if f["role"]=="drop" else "_Unwind_Resume"
            check(s.removeprefix(".text.")==expect and (k,d)==(4,-4),"PLT32 role")
        emitted.append(i)
    check(len(emitted)==8,"missing group definitions")
    candidates=v.matches(bytes.fromhex(template["body"]),[r[0] for r in template["fields"]])
    graph={}
    for pc in sorted(candidates):
        children=[]
        other=[]
        for o,s,k,d in template["fields"]:
            q=pc+o+word(v.at(pc+o,4))-d
            if "drop_in_place" in s:
                check(k==4 and q in candidates,"unmatched recursive child")
                children.append(q)
            else:
                if k==9:
                    check(q in v.got and v.dyn[q] in v.sizes,"bad import")
                elif s=="_Unwind_Resume":
                    check(q==v.plt[s],"bad unwind import")
                else:
                    check(k==4 and q in v.sizes,"bad direct call")
                other.append((o,s,q))
        graph[pc]=dict(children=children,other=other)
    loc,shr=nonrecursive(graph)
    out=[]
    for a,m in subjects.items():
        body=bytearray.fromhex(m["body"])
        reloc=[]
        i=by_size[len(body)]
        for off in m["fields"]:
            o,k,d,role=(off[q] for q in ("offset","kind","addend","role"))
            check(i in emitted and (k,d)==(4,-4) and body[o:o+4]==bytes(4),"unexpected input")
            target={"drop":loc,"resume":v.plt["_Unwind_Resume"]}[role]
            struct.pack_into("<i",body,o,target-a-o+d)
            reloc.append(dict(**off,destination=target,encoded=body[o:o+4].hex()))
        out.append(dict(start=a,size=len(body),arity=m["count"],model=i,payload=m["payload"],
                        template_sha256=sha(bytes.fromhex(m["body"])),destination_fields=reloc,
                        predicted=body.hex(),predicted_sha256=sha(body)))
    generic=baseline["cleanup"]["large"][one(baseline["called"]["large"])]
    negative=v.matches(bytes.fromhex(generic["body"]),[r[0] for r in generic["fields"]])
    return subjects,dict(local=loc,shared=shr,local_symbol=local,shared_symbol=shared,helpers=helpers,
                         generic_size=len(generic["body"])//2,generic_matches=negative,graph=graph,records=out)


def discover(v,subjects,graph):
    tables=catalogue(v,v.excluded)
    wanted=set(tables)|set(subjects)|set(graph)|set(HIDDEN_CALLERS)
    refs=v.incoming(wanted)
    users={}
    for h in sorted(subjects):
        for caller,site in refs[h]:
            raw=v.at(site,5)
            check(raw[0]==0xe8 and at_target(raw,site,1)==h and caller not in users,
                  "not a unique direct group call")
            items=leaves(v,tables,caller)
            users[caller]=dict(helper=h,call=site,tables=items)
    return tables,refs,users


def classify(tables,subjects,users):
    used=defaultdict(set)
    for p,entry in users.items():
        for _,t in entry["tables"]:
            used[t].add(p)
    def style(a):
        return subjects[users[a]["helper"]]["payload"]
    def styles(ps):
        return {style(p) for p in ps}
    for table,callers in used.items():
        check(len(styles(callers))==1,"disjoint table class disagreement")
    direct=Counter()
    for a,record in users.items():
        others={p for _,t in record["tables"] for p in used[t] if p!=a}
        group=styles(others)
        direct[(style(a),"none" if not group else "ok" if group=={style(a)} else "wrong")]+=1
    index=defaultdict(set)
    for t in used:
        d=tables[t]
        for n in (2,3):
            index[d[:2],n,d[n]].add(t)

    def separate(t,distinct):
        # For each method, use another table with the same receiver shape
        # and a different opposite method. Exclude every caller of t.
        d=tables[t]
        two=[]
        for n in (2,3):
            hits=sorted((x,p,users[p]["helper"]) for x in index[d[:2],n,d[n]]
                        if x!=t and (not distinct or tables[x][5-n]!=d[5-n])
                        for p in used[x]-used.get(t,set()))
            two.append(hits)
        return two

    def decide(evidence):
        classes=[styles(p for x,p,h in part) for part in evidence]
        return one(classes[0]) if len(classes[0])==1 and classes[0]==classes[1] else None

    controls=[]
    for distinct in (True,False):
        metrics=Counter()
        issued=[]
        for t in sorted(used):
            expected=one(styles(used[t]))
            info=separate(t,distinct)
            sides=[styles(p for x,p,h in part) for part in info]
            predicted=decide(info)
            for label,V in zip(("visit","construct"),sides):
                if len(V)==1:
                    metrics[label+("_ok" if one(V)==expected else "_wrong")]+=1
            if predicted:
                metrics["both_ok" if expected==predicted else "both_wrong"]+=1
                issued.append([t,predicted,expected])
        controls.append(dict(distinct=distinct,counts=dict(metrics),issued=issued))
    result=dict(unique_tables=len(used),shared_tables=sum(len(rows)>1 for rows in used.values()),
                leave_one_caller={k+"/"+v:n for (k,v),n in direct.items()},controls=controls)
    return used,separate,decide,result
