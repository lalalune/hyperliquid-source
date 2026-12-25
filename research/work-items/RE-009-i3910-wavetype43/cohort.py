"""Test first occurrence order. Consume only disjoint LEAs and prior forecasts."""

from collections import Counter
from hidden import check,one,sha
from leaves import runs
from twin import leaves


def inversions(seq):
    return sum(a>b for i,a in enumerate(seq) for b in seq[i+1:])


def profiles(bank,models):
    # A body match requires the complete compiler body and the entire RELA schema.
    for digest,(raw,relocs) in bank["templates"].items():
        body=bytes.fromhex(raw)
        check(sha(body)==digest and all(body[i:i+4]==bytes(4) for i,t,d in relocs),"Rust object")
    tests={}
    found=set()
    for label,parts in bank["profiles"].items():
        family,units,mode=label.split("-")
        stats=[]
        for part in parts:
            cc=part["consumers"]
            check(cc==sorted(cc),"section order")
            length=one({r[-1][1] for i,s,n,r,d in cc})
            check(part["layouts"][str(length)]==[8,8],"length descriptor")
            seq=list(dict.fromkeys(x for i,s,n,r,d in cc for off,x in r))
            check(seq==part["first_use"] and inversions(seq)==part["inversions"],"full order")
            front=[x for x in seq if x!=length]
            check(all(x!=length for _,s,n,r,d in cc for off,x in r[:-1]),"length alias")
            check((inversions(front)==0)==(mode=="generic"),"generic/export order counterexample")
            hit=[]
            for i,s,n,r,d in cc:
                body,relas=bank["templates"][d]
                check(n*2==len(body) and all([o,2,-4] in relas for o,x in r),"compiler LEAs")
                for a,(fam,m) in models.items():
                    if fam==family and body==m["body"]:
                        check(sorted([f["offset"],f["kind"],f["addend"]] for f in m["fields"])==relas,
                              "compiler RELA shape")
                        hit.append([a,i,d])
                        if mode=="generic":
                            found.add(a)
            stats.append(dict(count=len(cc),sizes=sorted(set(c[2] for c in cc)),
                              length_section=length,matched=hit,without_length=front,
                              inversions_without_length=inversions(front),all_inversions=inversions(seq)))
        tests[label]=stats
    check(found==set(models) and len(tests)==19,"missing rebuilt model")
    return tests


def walk(slots,required):
    """All paths through states counting consecutive first uses. No greedy tie-breaking."""
    rank={x:i for i,x in enumerate(required)}
    paths={0:1}
    transitions=[]
    for p,k,domain in slots:
        follow=Counter()
        edges=[]
        for n,count in paths.items():
            for x in domain:
                r=rank.get(x,-1)
                if r>n:
                    continue
                u=n+int(r==n)
                follow[u]+=count
                edges.append((n,u,x))
        transitions.append(edges)
        paths=follow
    if len(required) not in paths:
        return 0,{}
    viable={len(required)}
    out={}
    for (p,k,_),edges in reversed(list(zip(slots,transitions,strict=True))):
        ok=[(n,x) for n,u,x in edges if u in viable]
        out[p,k]=sorted({x for n,x in ok})
        viable={n for n,x in ok}
    check(viable=={0},"impossible reconstruction")
    return paths[len(required)],out


def controls(body,required,tables,subjects):
    all_values=sorted({x for _,_,d in body for x in d})
    trials=[]
    totals=Counter()
    for j,(p,k,d) in enumerate(body):
        if p in subjects:
            continue
        actual=one(d)
        allowed=[y for y in all_values if tables[y][:2]==tables[actual][:2]]
        if len(allowed)==1:
            totals["layout_alone"]+=1
            continue
        _,possible=walk(body[:j]+[(p,k,allowed)]+body[j+1:],required)
        options=possible[p,k]
        check(actual in options,"failed hold-one-field test")
        outcome="hit" if len(options)==1 else "abstain"
        totals[outcome]+=1
        if tables[actual][:2]==(20,1):
            totals["key_"+outcome]+=1
        trials.append([p,k,actual,allowed,options])
    return dict(trials=trials,totals=totals)


def cohort(v,tables,subjects,rows,scope):
    lo=runs(tables)
    indexed=sorted(set(v.sizes)|set(subjects))
    incoming=v.incoming(set(tables))
    groups=[]
    proposed={}
    lengths=sorted({f["target"] for p,k in scope for f in rows[p]["fields"] if f["role"]=="length"})
    check(len(lengths)==3 and None not in lengths,"collection lengths")
    for t in lengths:
        visible={p for p,s in incoming[t]}
        segments=[]
        for i,p in enumerate(indexed):
            if p in subjects:
                ds=[f["target"] for f in rows[p]["fields"]
                    if f["role"].startswith("leaf") or f["role"]=="length"]
            elif p in visible:
                ds=[x for s,x in leaves(v,tables,p)]
            else:
                continue
            if not (2<=len(ds)<=3 and ds[-1]==t):
                continue
            if not segments or segments[-1][-1][0]!=i-1:
                segments.append([])
            segments[-1].append((i,p))
        interest={p for p,k in scope}
        pcs=one([p for i,p in seg] for seg in segments if any(p in interest for i,p in seg))
        slots=[]
        for j,p in enumerate(pcs):
            if p in subjects:
                n=subjects[p]
                for f in rows[p]["fields"]:
                    if f["role"].startswith("leaf"):
                        d=[f["target"]] if f["target"] else f["candidates"]
                        slots.append((p,f["offset"],d))
            else:
                n=v.sizes[p]
                ins={q.address:q for q in v.code(p)}
                for site,x in leaves(v,tables,p)[:-1]:
                    slots.append((p,site+ins[site].size-4-p,[x]))
            check(j+1==len(pcs) or ((p+n+15)&~15)==pcs[j+1],"gap in carrier run")
        votes=Counter(lo[d[0]] for p,k,d in slots if p not in subjects)
        group=one(x for x,n in votes.items() if n==max(votes.values()))
        holders={x for p,k,d in slots if p not in subjects for x in d if lo[x]==group}
        start,end=min(holders),max(holders)
        earlier={}
        for p in sorted(visible):
            if p>=pcs[0]:
                continue
            refs=leaves(v,tables,p)
            if 2<=len(refs)<=3 and refs[-1][1]==t:
                earlier[p]=refs
        omit={x for refs in earlier.values() for site,x in refs}
        interval=list(range(start,end+1,40))
        required=[x for x in interval if x not in omit]
        count,options=walk(slots,required)
        check(count>0 and len(options)==len(slots),"ordered coverage")
        reverse=walk(slots,required[::-1])[0]
        check(reverse==0,"reversal survived")
        no_omit=walk(slots,interval)[0]
        unrestricted=walk(slots,[])[0]
        # Recompute with one required descriptor permitted to be absent, at every rank.
        loose={k:set(o) for k,o in options.items() if k in scope}
        live=[]
        for j,x in enumerate(required):
            n,labels=walk(slots,required[:j]+required[j+1:])
            live.append([x,n])
            if n:
                for k in loose:
                    loose[k].update(labels[k])
        for k in loose:
            proposed[k]=dict(ordered=options[k],drop_one_requirement=sorted(loose[k]),length=t)
        results=controls(slots,required,tables,subjects)
        groups.append(dict(length=t,pcs=pcs,slots=slots,runs=votes,primary=group,
                           start=start,end=end,earlier=earlier,required=required,
                           paths=count,reversed_paths=reverse,without_earlier_exclusion=no_omit,
                           unconstrained_paths=unrestricted,optional_one=live,controls=results))
    check(set(proposed)==set(scope),"group coverage")
    return proposed,groups
