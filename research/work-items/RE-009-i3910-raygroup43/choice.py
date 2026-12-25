"""Independent conditional checks for the two-child caller relationship."""
from collections import Counter
from mask import HIDDEN_CALLERS,check,equivalent,indirect,leaves,load,one,pair_inputs,sha
from twin import LAUNCHERS


def route(v,tables,refs,users,subjects):
    launches=pair_inputs(v,tables)
    lower,upper=LAUNCHERS
    trace=[]
    for j,index in enumerate([15,1,1,1,5]):
        children=[leaves(v,tables,p) for p in (lower,upper)]
        x,y=([t for site,t in row] for row in children)
        check([tables[t][:2] for t in x]==[tables[t][:2] for t in y],"sibling layouts")
        if j==0:
            check(x[index]==launches[index][2] and y[index]==launches[index][4],"launch")
        else:
            check([p-lower for p,t in children[0]]==[p-upper for p,t in children[1]],"child offsets")
            a,b=[subjects[users[p]["helper"]] for p in (lower,upper)]
            check(a==b,"different grouped parent")
        trace.append(dict(lower=lower,upper=upper,index=index,children=children,
                          receiver=[tables[x[index]],tables[y[index]]]))
        lower,upper=[tables[t][2] for t in (x[index],y[index])]
    sizes=[tables[t][0] for t in x]
    check(sizes==[20,40,8,12,8,8],"layout")
    words=[x[2],y[2]]
    check(tables[x[2]]==tables[y[2]],"scalar method pair")
    constructors=[tables[t][3] for t in (x[index],y[index])]
    direct=[]
    ordered=sorted(set(v.sizes)|set(v.excluded))
    for c in constructors:
        pos=ordered.index(c)
        direct.append(ordered[pos+1:pos+3])
        raw=v.at(c,v.sizes[c])
        check(len(raw)==77 and all(bytes.fromhex(sig) in raw for sig in [
            "bf30000000","48b9010000000000008048890848894818",
            "48c70302000000","48c7431002000000"]),"two 24-byte slots")
    check(equivalent(v,constructors[0])==equivalent(v,constructors[1]),"different initializer")
    lo,hi=direct
    check(lo==sorted(HIDDEN_CALLERS) and lo[0]==lower and hi[1]==upper,"receiver identities")
    separate,site=one(refs[lo[1]])
    check(not refs[lo[0]] and v.at(site,1)==b"\xe8","second caller")
    calls=[d for off,d in equivalent(v,separate)[1]]
    check(calls[:2]==[constructors[0],lo[1]],"first two edges in external caller")
    companion={}
    for pc in hi:
        norm,fields=equivalent(v,pc)
        check([o for o,d in fields]==[61,91,121,150] and v.sizes[pc]==164,"direct edge sequence")
        init,visit,zero,empty=[d for o,d in fields]
        check((v.dyn[visit],v.dyn[init])==tables[words[0]][2:4],"scalar visit,init")
        marker=(equivalent(v,empty),indirect(v,zero))
        companion[pc]=dict(normalized=norm,fields=fields,marker=marker)
    check(companion[hi[0]]["normalized"]==companion[hi[1]]["normalized"] and
          companion[hi[0]]["marker"]==companion[hi[1]]["marker"],"companion correspondence")
    return dict(trace=trace,words=words,constructors=constructors,omitted=lo,visible=hi,
                second_use=[separate,site],companion=companion),marker


def experiment(v,subjects,companion):
    outcomes=[]
    for name,section in sorted(load("inline.json").items()):
        kind,marker,profile=name.split("-")
        units={s["translation_unit"] for s in section.values()}
        check(len(units)==1,"mixed compilation units")
        def matches(s):
            return v.matches(bytes.fromhex(s["body"]),[f[0] for f in s["fields"]])
        paired=section["paired"]
        hits=matches(paired)
        entry=dict(profile=name,direct_size=len(paired["body"])//2,hits=hits,
                   fields=paired["fields"],companion_matches=set(companion)<=set(hits))
        if profile=="outlined":
            caller=section["caller"]
            gr=one(k for k in section if "4pair5group" in k)
            group=section[gr]
            check([(o,k,d) for o,s,k,d in caller["fields"]]==[(15,2,-4),(36,2,-4),(92,4,-4)] and
                  len(caller["body"])==202 and caller["fields"][2][1].removeprefix(".text.")==gr,
                  "no direct group symbol")
            helper=one(h for h,m in subjects.items() if group["body"]==m["body"])
            m=subjects[helper]
            check(m["count"]==2 and
                  [(f["offset"],f["kind"],f["addend"]) for f in m["fields"]]==
                  [(o,k,d) for o,s,k,d in group["fields"]],"wrong group RELA")
            entry.update(caller_size=101,caller_sha256=sha(bytes.fromhex(caller["body"])),
                         caller_matches=matches(caller),group=helper,group_size=len(group["body"])//2)
        outcomes.append(entry)
    check(len(outcomes)==12 and len({x["caller_sha256"] for x in outcomes if "group" in x})==1,
          "compiler matrix")
    joint=one(x for x in outcomes if "group" in x and x["companion_matches"])
    solo=[x["profile"] for x in outcomes if "group" not in x and x["companion_matches"]]
    check(len(solo)==3,"solo control")
    return dict(builds=outcomes,joint_profile=joint["profile"],joint_group=joint["group"],
                separate_unit_fits=solo)


def assess(v,tables,subjects,refs,users,used,separate,decide):
    info,marker=route(v,tables,refs,users,subjects)
    model=experiment(v,subjects,info["visible"])
    # Table method classifier independent of code placement. Never read
    # the two erased callers, including their table choices.
    alternatives=sorted(t for t,d in tables.items() if d[:2]==(0,1)
                        and (equivalent(v,d[2]),indirect(v,d[3]))==marker)
    noncode=set(v.dyn.values())
    orphan=sorted(t for t in tables if not refs[t] and t not in noncode)
    check(len(orphan)==2 and set(orphan)<=set(alternatives) and tables[orphan[0]]==tables[orphan[1]],
          "unexpected unreferenced descriptors")
    guesses=[]
    for t in orphan:
        evidence=separate(t,True)
        result=decide(evidence)
        if not result:
            raise ValueError("no two-sided prediction")
        guesses.append(dict(table=t,record=tables[t],separate=evidence,style=result,
                            group=one(a for a,m in subjects.items()
                                      if m["count"]==2 and m["payload"]==result)))
    check({x["group"] for x in guesses}=={model["joint_group"]},"disagreeing witnesses")
    words=[[(p,users[p]["helper"]) for p in sorted(used[t])] for t in info["words"]]
    def style(a):
        return subjects[users[a]["helper"]]["payload"]
    lengths=Counter()
    analogues=[]
    edges=Counter()
    mixed=[]
    for p,u in sorted(users.items()):
        ids=[t for site,t in u["tables"]]
        if v.sizes[p]==101:
            lengths[style(p)]+=1
        if len(ids)==2 and tables[ids[0]]==tables[info["words"][0]] and ids[1] in alternatives:
            analogues.append([p,ids,u["helper"]])
        for t in ids:
            q=indirect(v,tables[t][2])
            if q in users:
                edges[style(p)+"/"+style(q)]+=1
                if style(p)!=style(q):
                    mixed.append([p,t,q])
    check(len(mixed)==21 and len(analogues)==10 and lengths=={"large":116},"counterexamples")
    return dict(route=info,model=model,marker_alternatives=alternatives,orphan_methods=guesses,
                shared_word_evidence=words,control_101=dict(lengths),layout_analogues=analogues,
                visible_transitions=dict(edges),mixed=mixed)
