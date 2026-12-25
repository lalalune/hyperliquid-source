"""Disjoint companion traversal. No subject body, unwind data or measured cell is an input."""
from collections import defaultdict
from hidden import at_target,check,one,sha
from population import lane
from peers import unanimous

LAUNCHERS=(0x2b7f5b0,0x54423c0)


def indirect(v,a):
    seen=set()
    while v.sizes.get(a) in (5,6):
        check(a not in seen,"loop")
        seen.add(a)
        b=v.at(a,v.sizes[a])
        if b[0]==0xe9:
            a=at_target(b,a,1)
        elif b[:2]==b"\xff%":
            a=v.dyn[at_target(b,a,2)]
        else:
            break
    return a


def leaves(v,tables,pc):
    return [(i.address,d) for i in v.code(pc) if i.mnemonic=="lea" and "rip" in i.op_str
            if (d:=at_target(i.bytes,i.address,i.size-4)) in tables]


def equivalent(v,pc):
    # Comparison of complete, exterior callers only. Save every ignored span.
    b=bytearray(v.at(pc,v.sizes[pc]))
    omitted=[]
    for i in v.code(pc):
        if (i.bytes[0] in (0xe8,0xe9) and i.size==5 or
                "rip" in i.op_str and i.mnemonic in ("call","jmp","lea")):
            o=i.address+i.size-pc-4
            omitted.append((o,at_target(b,pc,o)))
            b[o:o+4]=bytes(4)
    return sha(b),omitted


def pair_inputs(v,tables):
    prior={}
    for a in LAUNCHERS:
        sources={}
        base=None
        for i in v.code(a):
            if "[rdi" in i.op_str:
                base=i.op_str.split(", ")[-1]
            if i.mnemonic=="lea" and "rip" in i.op_str:
                t=at_target(i.bytes,i.address,i.size-4)
                if t in tables:
                    check(base not in sources,"receiver capture")
                    sources[base]=(i.address,t)
        prior[a]=sources
    left,right=map(prior.get,LAUNCHERS)
    check(len(left)==45 and list(left)==list(right),"paired launch")
    pairs=[]
    for j,k in enumerate(left):
        p,x=left[k]
        q,y=right[k]
        check(tables[x][:2]==tables[y][:2] and x==left[None][1]+40*j
              and y==right[None][1]+40*j,"launcher shape")
        pairs.append((k,p,x,q,y))
    return pairs


def twin(v,tables,subjects,peers,pred,proof):
    launches=pair_inputs(v,tables)
    pairs=defaultdict(list)
    stages=[]
    def visit(x,y,path):
        if (x,y) in path:
            return
        path=path+[(x,y)]
        a,b=[indirect(v,tables[t][2]) for t in (x,y)]
        if a==b or b in subjects:
            return
        if a in subjects:
            fam,m,offs=subjects[a]
            check(b in peers and v.bindings(b,m)==peers[b][2],"unverified alternate model")
            pairs[a].append((b,path))
            return
        if a not in v.sizes or b not in v.sizes:
            return
        l,r=equivalent(v,a),equivalent(v,b)
        stages.append((a,b,l,r))
        if l[0]!=r[0]:
            return
        left,right=leaves(v,tables,a),leaves(v,tables,b)
        check(len(left)==len(right),"operand count")
        for (p,j),(q,k) in zip(left,right):
            check(p-a==q-b and tables[j][:2]==tables[k][:2],"companion layout")
            visit(j,k,path)
    for _,p,x,q,y in launches:
        visit(x,y,[])
    rows=[]
    paired={}
    for a,paths in sorted(pairs.items()):
        b=one(set(t for t,path in paths))
        fam,m,offs=subjects[a]
        peer=peers[b][2]
        length=[f["offset"] for f in m["fields"] if lane(fam,m,f)=="length"]
        for f in m["fields"]:
            if not lane(fam,m,f).startswith("leaf"):
                continue
            o=f["offset"]
            r=peer[o]
            opts=proof["carriers"][a]["by_cleanup"][o]
            def usable(t):
                # The RHS can separately use usize and u64 tables even when
                # both entry pairs alias. Preserve that distinction.
                return all((peer[u]==r)==(pred[a,u][0]==t) for u in length)
            candidates=[t for t in opts if usable(t)]
            literal=[t for t in candidates if tables[t][2:4]==tables[r][2:4]]
            stripped=[]
            tags=[]
            for t in candidates:
                p,q=tables[t][2:4]
                j,k=tables[r][2:4]
                if any(y not in v.sizes for y in (p,q,j,k)):
                    continue
                if (equivalent(v,p)[0],equivalent(v,q)[0])!=(equivalent(v,j)[0],equivalent(v,k)[0]):
                    continue
                stripped.append(t)
                # Two 104-byte receivers have identical visitor instructions
                # and shared drops. Identify the distinct nested markers.
                L=leaves(v,tables,p)
                R=leaves(v,tables,j)
                if len(L)==len(R) and L and all(s-p==z-j and tables[h][:2]==tables[g][:2]
                                              for (s,h),(z,g) in zip(L,R)):
                    if any(tables[h][2:4]==tables[g][2:4] for (_,h),(_,g) in zip(L,R)):
                        tags.append(t)
            chosen=unanimous(literal or tags or stripped)
            if chosen is not None:
                paired[a,o]=chosen
            rows.append(dict(start=a,offset=o,other=b,descriptor=r,layouts=opts,
                             nonaliased=candidates,methods=literal,normalized=stripped,
                             shared_marker=tags,predicted=chosen))
    return paired,dict(launches=launches,stages=stages,paths=dict(pairs),rows=rows)
