"""Constrained descriptor assignments. An unobserved edge must be supported by a full matching."""
from bisect import bisect_left
from collections import Counter,defaultdict
from itertools import product
import struct
from hidden import at_target,check,one
from population import CARRIERS,lane,count
from peers import role_map,unanimous


def cleanup(v,drop,fam,size):
    # Map's JNO selects the VecDeque path. With no dropped element the
    # path skips immediately for zero capacity or returns for a ZST.
    code=v.code(drop)
    if fam=="maps":
        q=one(i for i in code if i.mnemonic=="jno")
        j=one(i for i in code if i.address==int(q.op_str,16))
        return j.mnemonic not in ("jae","ret")
    if fam=="lists" and size in (72,56):
        # The table allocation is released first. An additional call before
        # the normal return is for destruction of entries.
        first=code[:next(k for k,i in enumerate(code) if i.mnemonic=="ret")]
        return sum(i.mnemonic=="call" for i in first)>1
    if fam=="lists" or fam=="sets" and size==32:
        # Vec and VecDeque can simply tail jump to deallocation.
        return any(i.mnemonic=="call" for i in code)
    return None


def signature(v,anchor,fam):
    size,_,_,_,drop=anchor
    return cleanup(v,drop,fam,size)


def cleanup_controls(v,tables,anchors,peers):
    rows=[]
    for a,(fam,m,e) in peers.items():
        if fam not in CARRIERS:
            continue
        values=[tables[e[f["offset"]]][4] for f in m["fields"] if lane(fam,m,f).startswith("leaf")]
        for x in anchors[a]:
            expected=signature(v,tables[x],fam)
            if expected is None:
                continue
            check(expected==any(values),"destructor classification")
            rows.append((a,x,tables[x][4],values,expected))
    return rows


def runs(tables):
    lo={}
    for t in sorted(tables):
        lo[t]=lo.get(t-40,t)
    return lo


def neighbours(v,models,peers,subjects,anchors,tables,ctors):
    # A code island is a maximal run of complete indexed carrier or
    # constructor FDEs with the same arity. Other intervening FDEs split it.
    types={a:count(f,m) for a,(f,m,e) in {**peers,**subjects}.items() if f in CARRIERS}
    types.update(ctors)
    sizes={**v.sizes,**{a:len(m["body"])//2 for a,(f,m,e) in subjects.items()}}
    components={}
    prev=None
    for a in sorted(sizes):
        if a in types:
            if prev in types and ((prev+sizes[prev]+15)&~15)==a and types[prev]==types[a]:
                components[a]=components[prev]
            else:
                components[a]=a
        prev=a
    return components


def row_calls(v,p):
    code=v.code(p)
    q=one(i for i in code if i.mnemonic=="jno")
    j=next(k for k,i in enumerate(code) if i.address==int(q.op_str,16))
    return targets(v,p,code[j:])


def targets(v,p,code=None):
    return {int(i.op_str,16) for i in (v.code(p) if code is None else code)
            if i.mnemonic in ("call","jmp") and i.op_str.startswith("0x")
            and int(i.op_str,16) in v.sizes and int(i.op_str,16)!=p}


def cleanup_targets(v,p,k,size):
    if k=="maps":
        base=row_calls(v,p)
        return base|{t for b in base for t in targets(v,b)}
    return targets(v,p)


def nested_stride(v,p):
    # An array of heap owners. Use only the descriptor's actual inner
    # allocation expression and the one between successive frees in an index.
    code=v.code(p)
    calls=[i for i,k in enumerate(code) if k.mnemonic=="call" and k.op_str=="r13"]
    if not calls:
        return None
    tail=code[calls[0]+1:calls[1] if len(calls)>1 else len(code)]
    def amount(ins):
        return int(ins.op_str.rsplit(", ",1)[1],0)
    sizes=[amount(i) for i in tail if i.mnemonic=="imul" and i.op_str.startswith("rsi, rax, ")]
    sizes.extend(1<<amount(i) for i in tail if i.mnemonic=="shl" and i.op_str.startswith("rsi, "))
    return unanimous(sizes)


def matching(domains,avoid=None,force=None):
    # Surjection from held-out fields onto otherwise unreferenced descriptors,
    # allowing repeated uses. One distinguished field per descriptor suffices.
    keys=sorted(domains,key=lambda x:(len(domains[x]),x))
    out={}
    def visit(t,seen):
        for field in sorted(domains[t]):
            if (t,field)==avoid or field in seen or force and t!=force[0] and field==force[1]:
                continue
            seen.add(field)
            if field not in out or visit(out[field],seen):
                out[field]=t
                return True
        return False
    if force:
        if force[1] not in domains[force[0]]:
            return None
        out[force[1]]=force[0]
        keys.remove(force[0])
    for k in keys:
        if not visit(k,set()):
            return None
    return out


def pairings(domains):
    example=matching(domains)
    check(example is not None,"impossible retained table")
    necessary={f:t for f,t in sorted(example.items()) if matching(domains,avoid=(t,f)) is None}
    possible={t:[f for f in sorted(D) if matching(domains,force=(t,f)) is not None] for t,D in domains.items()}
    return necessary,possible


def solve(v,models,subjects,tables,anchors,peers,ctors,pred,incoming):
    identity=cleanup_controls(v,tables,anchors,peers)
    lo=runs(tables)
    dynamic=set(v.dyn.values())
    free=sorted(t for t in tables if not incoming[t] and t not in dynamic)
    components=neighbours(v,models,peers,subjects,anchors,tables,ctors)
    evidence={}
    selected={}
    peers_by_pc={}
    for b,(family,m,e) in peers.items():
        if family not in CARRIERS:
            continue
        labels=role_map(family,m,e)
        peers_by_pc[b]=(labels.get("length"),{tables[t][3] for t in anchors[b]},
                        {lo[x] for k,x in labels.items() if k.startswith("leaf") or k=="length"})
    for a,(fam,m,offsets) in subjects.items():
        if fam not in CARRIERS:
            continue
        length=next((pred[a,f["offset"]][0] for f in m["fields"] if lane(fam,m,f)=="length"),None)
        cs={tables[t][3] for t in anchors[a]}
        adjacent=sorted(b for b,(word,cset,z) in peers_by_pc.items() if
                        length is not None and length==word or
                        length is None and word is None and (cset&cs or components[a]==components[b]))
        allowed={start for b in adjacent for start in peers_by_pc[b][2]}
        check(allowed,"no disjoint carrier witnesses")
        layouts={f["offset"]:tuple(f["leaf"][1:]) for f in m["fields"] if lane(fam,m,f).startswith("leaf")}
        possible={o:sorted(x for x,d in tables.items() if lo[x] in allowed and d[:2]==sz)
                  for o,sz in layouts.items()}
        need=one({signature(v,tables[t],fam) for t in anchors[a]})
        drops=sorted(set(tables[t][4] for t in anchors[a]))
        combinations=[tuple(z) for z in product(*possible.values())
                      if need is None or any(tables[x][4] for x in z)==need]
        check(combinations,"impossible destructor and layout")
        allowed_values={o:sorted({z[i] for z in combinations}) for i,o in enumerate(layouts)}
        for o,X in allowed_values.items():
            selected[a,o]=X
        evidence[a]=dict(anchors=anchors[a],witnesses=adjacent,runs=sorted(allowed),drops=drops,
                         cleanup=need,layouts=layouts,by_shape=possible,by_cleanup=allowed_values)
    # All entries of every retained run are tested. No distance cutoff or
    # assumption that the ith code entry uses the ith table.
    domain={t:sorted(f for f,X in selected.items() if t in X) for t in free}
    base,possible=pairings(domain)
    proof=dict(base_required=[(a,o,t) for (a,o),t in sorted(base.items())],
               controls=identity,free=free,runs={t:lo[t] for t in free},domains=domain,
               before=possible,carriers=evidence)
    return proof,base,possible
def trace(v,tables,proof,subjects,possible):
    # Compare the owner's element destructor (which can be outlined or
    # inlined in VecDeque or IndexMap) to the candidate element's own drop.
    # No absolute code distance, count or frequency rule is used.
    links=[]
    specific=defaultdict(list)
    data={}
    for t,cells in possible.items():
        d=tables[t][4]
        if len(cells)<2 or not d:
            continue
        leaves=({d}|targets(v,d))-set(v.plt.values())
        stride=nested_stride(v,d)
        for a,o in cells:
            fam,m,offs=subjects[a]
            for q in proof["carriers"][a]["anchors"]:
                size,_,_,_,root=tables[q]
                adjacent=cleanup_targets(v,root,fam,size)
                # The store can call a row cleanup wrapper, then the item
                # destructor, then its immediate helper.
                frontier=adjacent|{p for b in adjacent for p in targets(v,b)}
                shared=sorted(leaves&frontier)
                inner=nested_stride(v,root)
                links.append((t,a,o,d,root,shared,stride,inner))
                if shared or stride is not None and stride==inner:
                    specific[t].append((a,o))
    narrowed={t:sorted(set(specific[t])) if t in specific else cells for t,cells in possible.items()}
    required,remaining=pairings(narrowed)
    proof.update(drop_intersections=links,after=remaining,
                 after_required=[(a,o,t) for (a,o),t in sorted(required.items())])
    return required,remaining
def extra_holdouts(v,models,tables,anchors,peers,subjects,ctors,incoming,proof):
    """Withhold one additional disjoint carrier's leaf references.

    This tests descriptor retention and earlier layout/drop screening, conditional
    on cohort identity. Exclude the extra carrier from its own run witnesses.
    The 58 original subject bodies remain invisible throughout.
    """
    components=neighbours(v,models,peers,subjects,anchors,tables,ctors)
    lo=runs(tables)
    dyn=set(v.dyn.values())
    carriers={}
    for p,(fam,m,e) in peers.items():
        if fam in CARRIERS:
            roles=role_map(fam,m,e)
            family={tables[t][3] for t in anchors[p]}
            refs={lo[q] for k,q in roles.items() if k=="length" or k.startswith("leaf")}
            carriers[p]=(roles.get("length"),family,refs)
    rows=[]
    for p,(word,cs,original) in sorted(carriers.items()):
        fam,m,e=peers[p]
        added={q for q in tables if q not in dyn and {a for a,b in incoming[q]}=={p}}
        refs={start for a,(w,c,r) in carriers.items() if p!=a and
              (word is not None and word==w or word is None and w is None
               and (c&cs or components[a]==components[p])) for start in r}
        fs=[f for f in m["fields"] if lane(fam,m,f).startswith("leaf")]
        actual={(p,f["offset"]):e[f["offset"]] for f in fs}
        rec=dict(start=p,exclusive=sorted(added),observed=[(o,t) for (a,o),t in actual.items()])
        rows.append(rec)
        if not refs:
            rec["status"]="no disjoint run"
            continue
        need=one({signature(v,tables[t],fam) for t in anchors[p]})
        dims=[tuple(f["leaf"][1:]) for f in fs]
        opts=[[x for x,d in tables.items() if d[:2]==sz and lo[x] in refs] for sz in dims]
        candidates=[item for item in product(*opts) if need is None or need==any(tables[t][4] for t in item)]
        if not candidates:
            rec["status"]="no compatible run"
            continue
        free=sorted(set(proof["free"])|added)
        extra={(p,f["offset"]):{item[j] for item in candidates} for j,f in enumerate(fs)}
        existing={(a,o):X for a,record in proof["carriers"].items() for o,X in record["by_cleanup"].items()}
        domain={t:sorted(f for f,z in {**existing,**extra}.items() if t in z) for t in free}
        base=matching(domain)
        if base is None:
            rec["status"]="incomplete"
            continue
        needed={f:t for f,t in base.items() if f in extra and matching(domain,avoid=(t,f)) is None}
        for f,z in extra.items():
            if len(z)==1:
                needed[f]=one(z)
        rec["predicted"]=[(o,t) for (a,o),t in sorted(needed.items())]
        rec["status"]="compared" if needed else "ambiguous"
        rec["wrong"]=[o for f,t in needed.items() if t!=actual[f] for o in [f[1]]]
    return rows
