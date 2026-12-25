"""Held-out One wrappers and complete, separately compiled child functions."""
from hidden import check,load,one
from population import lane


def active(v,models,tables,peers,groups):
    rebuilt=load("bridge.json")
    # Verify that identifiers and reference patterns in the Rust probes
    # are *not* sufficient to infer global data order.
    seen=[]
    for obj in rebuilt["sections"]:
        slots=[]
        for _,name,targets in obj:
            for x in targets:
                if x not in slots:
                    slots.append(x)
        seen.append(slots)
    check(any(x!=sorted(x) for x in seen),"missing compiler counterexample")
    probes=[]
    for k,m in [*rebuilt["models"].items(),("aggregate",rebuilt["row"])]:
        fs=m["fields"]
        for a in sorted(v.matches(bytes.fromhex(m["body"]),[f["offset"] for f in fs])):
            e=v.bindings(a,m)
            leaves=[(e[f["offset"]],f.get("leaf",f.get("vtable"))[1:])
                    for f in fs if "leaf" in f or "vtable" in f]
            typed=all(t in tables and tuple(d)==tables[t][:2] for t,d in leaves)
            group=one(e[f["offset"]] for f in fs if f.get("role")=="group"
                      or k=="aggregate" and f["kind"]==4)
            offset=0
            if k=="aggregate":
                inside=tables[leaves[0][0]][2]
                check(inside in peers and peers[inside][0]=="maps","aggregate map member")
                elem=[f["leaf"][1:] for f in peers[inside][1]["fields"] if "leaf" in f]
                offset=leaves[1][1][0]
            else:
                elem=[d for _,d in leaves]
            alignment=max(x[1] for x in elem[:2])
            stride=(sum(x[0] for x in elem[:2])+alignment-1)&-alignment
            probes.append(dict(start=a,model=k,operands=e,layout=typed,
                               receiver=64 if k=="aggregate" else 32,
                               offset=offset,stride=stride,group=group,arity=groups[group][0],
                               bindings=[p for p,q in v.dyn.items() if q==a]))
    return probes,seen


def observe(v,drop):
    code=v.code(drop)
    head=one(i for i in code if i.mnemonic=="jno")
    first=next(i for i in code if i.mnemonic=="mov" and "[rdi" in i.op_str)
    check("[rdi" in first.op_str,"map owner")
    displacement={"qword ptr [rdi]":0,"qword ptr [rdi + 0x10]":16}[first.op_str.split(", ")[1]]
    j=next(k for k,i in enumerate(code) if i.address==int(head.op_str,16))
    row=code[j:]
    op=[(i.mnemonic,i.op_str) for i in row if i.mnemonic in ("imul","shl","lea")]
    if op==[("shl","rax, 4"),("lea","rsi, [rax + rax*2]")]:
        stride=(1<<4)*(1+2)
    elif op==[("lea","rcx, [rax + rax*4]"),("lea","rsi, [rax + rcx*8]")]:
        stride=1+(1+4)*8
    else:
        check(op and all(opcode=="imul" and expr.startswith("rsi, r14, ") for opcode,expr in op),
              "row multiplication")
        stride=one({int(expr.split(", ")[2],0) for opcode,expr in op})
    return displacement,stride,op


def predict(v,subjects,anchors,tables,probes,graph):
    matches={}
    evidence=[]
    for a,(fam,m,offsets) in sorted(subjects.items()):
        for f in m["fields"]:
            if lane(fam,m,f)!="near_visit":
                continue
            outside=[]
            for t in anchors[a]:
                d=tables[t]
                offset,stride,terms=observe(v,d[4])
                outside.append(dict(table=t,owner=d[4],size=d[0],offset=offset,stride=stride,terms=terms))
            size,off,width=one({(z["size"],z["offset"],z["stride"]) for z in outside})
            candidates=[]
            for row in probes:
                target=row["start"]
                row["incoming"]=graph[target]
                if (row["layout"] and row["arity"]==3 and not row["incoming"] and not row["bindings"]
                        and (row["receiver"],row["offset"],row["stride"])==(size,off,width)):
                    candidates.append(target)
            chosen=one(candidates)
            matches[a,f["offset"]]=chosen
            evidence.append(dict(start=a,offset=f["offset"],predicted=chosen,anchors=outside))
    return matches,evidence
