"""Operand labels from independent incoming constructor pairs and independent compiled neighbours."""
from collections import Counter,defaultdict
from hidden import check,one
from population import CARRIERS,UNIVERSAL,count,lane


def unanimous(observations):
    return one(set(observations)) if len(set(observations))==1 else None


def discover_ctors(v,models):
    out={}
    for model in models["constructors"]:
        fields=[x[0] for x in model["fields"]]
        m=dict(body=model["body"],fields=[dict(offset=x[0],kind=x[1],addend=x[2]) for x in model["fields"]])
        for pc in v.matches(bytes.fromhex(m["body"]),fields):
            links=v.bindings(pc,m)
            check(len(fields)==2 and all(links[f] in v.got for f in fields),"constructor imports")
            if pc in out:
                raise ValueError("constructor ambiguity")
            out[pc]=model["count"]
    return out


def role_map(fam,m,e):
    return {lane(fam,m,f):e[f["offset"]] for f in m["fields"]}


def local_controls(peers,anchors,tables,ctors):
    # A shape with a singleton slice uses a static [] or [T] descriptor as
    # well as a leaf. Equal slice references and a group bind a constructor
    # variant when its direct set peer is unavailable.
    shape_refs=defaultdict(set)
    for p,(fam,m,e) in peers.items():
        if fam!="shapes":
            continue
        slots=tuple(sorted(e[f["offset"]] for f in m["fields"] if "list" in f))
        g=role_map(fam,m,e).get("group")
        if len(slots)>=2 and g:
            shape_refs[(g,slots)].update(tables[x][3] for x in anchors[p])
    return {c:sorted(set.union(*(x for x in shape_refs.values() if c in x)))
            for c in set.union(*shape_refs.values()) if c in ctors}


def derive(v,models,subjects,tables,anchors,peers,groups):
    ctors=discover_ctors(v,models)
    aliases=local_controls(peers,anchors,tables,ctors)
    universal=defaultdict(lambda:defaultdict(list))
    by_ctor=defaultdict(lambda:defaultdict(list))
    labels={}
    for a,(fam,m,e) in peers.items():
        cs={tables[x][3] for x in anchors[a]}
        for f in m["fields"]:
            key=lane(fam,m,f)
            q=e[f["offset"]]
            if key in UNIVERSAL:
                universal[key][q].append((a,f["offset"],fam))
            if fam in CARRIERS or fam=="enums":
                if key=="length":
                    check(tables[q][:2]==(8,8),"measured length layout")
                if key=="group" and fam in CARRIERS:
                    check(groups[q][0]==count(fam,m),"disjoint group")
            if key=="group" or key=="length" or key.startswith("location"):
                for c in cs:
                    by_ctor[c][key].append((a,q))
    shared={}
    for k,z in universal.items():
        # A generic word in Pair<F, u64> can actually name a distinct
        # specialization. Neither of the two affected bodies is queried.
        good={q for q,rows in z.items() for p,o,f in rows
              if not (k.startswith("u64_") and f=="shapes")}
        shared[k]=one(good)
    for k in ("u64_children","u64_visit","grow_one"):
        check(shared[k] in v.got and v.dyn[shared[k]] in v.sizes,"indirect callee")
    for k in ("drop","fields 3"):
        check(shared[k] in v.sizes,"direct callee")
    length_pair=(8,8,v.dyn[shared["u64_visit"]],v.dyn[shared["u64_children"]],0)
    length_choices=sorted(x for x,d in tables.items() if d==length_pair)
    locations={}
    for a,(fam,m,off) in subjects.items():
        for f in m["fields"]:
            if "location" in f:
                path,line,col=f["location"]
                key=lane(fam,m,f)
                if key not in locations:
                    locations[key]=sorted(v.locations(path.encode(),line,col))
    results={}
    consulted={}
    loo=Counter()
    for a,(fam,m,off) in sorted({**peers,**subjects}.items()):
        incoming=sorted({tables[x][3] for x in anchors[a]})
        if fam in CARRIERS:
            check(all(ctors.get(c)==count(fam,m) for c in incoming),"entry child count")
        for f in m["fields"]:
            o=f["offset"]
            if o not in off:
                continue
            k=lane(fam,m,f)
            if k in UNIVERSAL:
                if a not in subjects:
                    continue
                pred=shared[k]
                why="role consensus"
            elif k in ("group","length") or k.startswith("location"):
                cs=incoming
                refs=sorted(set((p,q) for c in cs for p,q in by_ctor[c][k] if p!=a))
                why="same constructor"
                if not refs:
                    cs=sorted(set(x for c in cs for x in aliases.get(c,[])))
                    refs=sorted(set((p,q) for c in cs for p,q in by_ctor[c][k] if p!=a))
                    why="same static slices and group"
                pred=unanimous([q for p,q in refs])
                if a not in subjects:
                    if fam in CARRIERS or fam=="enums" and k=="length":
                        loo["abstain" if pred is None else "correct" if pred==off[o] else "wrong"]+=1
                    continue
                if pred is not None:
                    if k=="length":
                        check(pred in length_choices,"length target")
                    if k=="group":
                        check(groups[pred][0]==count(fam,m),"group arity")
                        if fam!="maps":
                            check(groups[pred][1]==m["payload"],"group payload")
                    if k in locations:
                        check(pred in locations[k],"location literal")
                idx=','.join(map(hex,cs))+"/"+k
                consulted[idx]=refs
            else:
                continue
            results[a,o]=(pred,why)
    log=dict(shared=shared,witnesses={k:dict(z) for k,z in universal.items()},locations=locations,
             length_choices=length_choices,groups=groups,consulted=consulted,
             leave_one_out=dict(loo),constructor_count=len(ctors),
             aliases={c:aliases[c] for a in subjects for t in anchors[a]
                      if (c:=tables[t][3]) in aliases})
    return results,log,ctors
