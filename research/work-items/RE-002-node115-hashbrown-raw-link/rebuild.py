"""Resolve remaining Wave 20 hashbrown cleanup and lookup bodies using outside panic references."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-reserve-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (R[k] for k in ("Z","S","T","digest","fields","require","read"))


def groups(p,paths,excluded=None):
    ptrs = set()
    for suffix in paths.values():
        require(p.ro.count(suffix+b"\0")==1,"single vendor path")
        end = p.ro.index(suffix+b"\0")+len(suffix)
        ptrs.add(p.base+p.ro.rindex(b"\0",0,end)+1)
    masked = p.rows | (excluded or {})
    labels,calls,_ = S["external_refs"](p.text,masked,set(p.rows))
    frames = sorted(p.frames)
    catalog = {pos:key for pos,addr in p.slots.items() if addr in ptrs and (key:=R["descriptor"](p,pos))}
    # Accept scanner results only at instruction boundaries inside a disjoint FDE.
    wanted = defaultdict(dict)
    for pos in catalog:
        for q in labels[pos]:
            fn = frames[bisect_right(frames,q)-1]
            if fn not in masked and q+7<=p.frames[fn]:
                wanted[fn][q] = pos
    for v,sites in calls.items():
        for q in sites:
            fn = frames[bisect_right(frames,q)-1]
            if fn not in masked and q+5<=p.frames[fn]:
                wanted[fn][q] = v
    external = defaultdict(list)
    edges = defaultdict(list)
    outgoing = defaultdict(list)
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    for fn,sites in sorted(wanted.items()):
        data = read(p.text,fn,p.frames[fn]-fn)
        for ins in md.disasm(data,fn):
            q = ins.address
            dst = sites.get(q)
            if dst in catalog and ins.mnemonic=="lea" and ins.size==7:
                op = ins.operands[1]
                require(op.type==capstone.x86.X86_OP_MEM and op.mem.base==capstone.x86.X86_REG_RIP and
                        q+7+op.mem.disp==dst,"source descriptor")
                external[fn].append((q,dst))
                edges[catalog[dst]].append((q,fn,dst))
            elif dst in p.rows and ins.mnemonic in ("call","jmp") and ins.size==5:
                require(ins.operands[0].imm==dst,"outside direct transfer")
                outgoing[dst].append((q,fn))
    # Connect consecutive vendor descriptors and pairs loaded by one FDE.
    parent = {v:v for v in catalog}
    def root(v):
        while parent[v]!=v:
            v = parent[v]
        return v
    def join(x,y):
        a,b = sorted((root(x),root(y)))
        parent[b] = a
        return a!=b
    for pos in sorted(catalog):
        if pos+24 in catalog:
            join(pos,pos+24)
    bridges = []
    for fn,sites in sorted(external.items()):
        q0,v0 = sites[0]
        for q,v in sites[1:]:
            if join(v0,v):
                bridges.append(dict(function=fn,sites=[q0,q],locations=[v0,v]))
    sets = defaultdict(dict)
    for pos,key in sorted(catalog.items()):
        table = sets[root(pos)]
        require(key not in table,"no repeated descriptor in a connected set")
        table[key] = pos
    # A fragment of panic descriptors with no outside LEA may be isolated
    # by interleaved versions. Accept only strictly nested fragments with a
    # unique enclosing group and no duplicated source keys.
    enclosed = {}
    for a,table in list(sets.items()):
        outer = [b for b,other in sets.items() if b<a and max(table.values())<max(other.values())]
        if outer:
            b, = outer
            require(table.keys().isdisjoint(sets[b]) and all(not labels[v] for v in table.values()),
                    "isolated fragment")
            sets[b].update(table)
            del sets[a]
            join(a,b)
            enclosed[a] = b
    return edges,external,outgoing,sets,{v:root(v) for v in catalog},bridges,enclosed


def compare(args):
    p = S["Placement"](args.deps)
    def select(w):
        return w["crate"]=="hashbrown" and "reserve_rehash" not in w["source_symbol"]
    compiled,identities = R["sources"](p,args,select)
    require(len(p.rows)==21 and len(compiled)==10,"remaining raw table windows")
    # Do not let the 26 reserve bodies that previously relied on two of
    # these helpers establish evidence for their own dependencies.
    reserves = {w["start"]:w for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                if w["crate"]=="hashbrown" and "reserve_rehash" in w["source_symbol"]}
    require(len(reserves)==26 and not reserves.keys() & p.rows.keys(),"excluded reserve bodies")
    edges,external,calls,sets,components,bridges,enclosed = groups(p,R["PATHS"],reserves)
    predicted,support,controls = {},{},[]
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        find = "4find17h" in t.name
        anchor = (R["RAW"],1886,29) if find else (R["RAW"],2489,9)
        sites = sorted(edges[anchor])
        index = bisect_left(sites,(v,))
        left,right = sites[index-1:index+1]
        require(left[1]!=right[1],"separate outside functions")
        group = components[left[2]]
        support[v] = dict(before=left,after=right,group=group)
        if left[2]!=right[2]:
            # At a group boundary require an adjacent outside FDE and
            # confirmation from a distinct caller of this exact function.
            require(find and (p.frames[left[1]]+15)&-16==v,"adjacent outside lookup")
            callers = [(q,fn,external[fn]) for q,fn in calls[v] if fn!=left[1] and
                       any(loc==left[2] for site,loc in external[fn])]
            require(callers and all(all(components[dst]==group for _,dst in seq) for _,_,seq in callers),
                    "outside direct callers corroborate the lookup")
            support[v]["callers"] = callers
        links = [R["static_link"](p,obj,ref,sets[group]) for ref in refs]
        predicted[v] = links,[]
        others = []
        for base,table in sorted(sets.items()):
            if group==base or not sets[group].keys() & table.keys():
                continue
            by_name = {R["display"](key):addr for key,addr in table.items()}
            locations = [f for f in links if f["role"]=="location"]
            if any(f["support"] not in by_name for f in locations):
                continue
            rejected = []
            for f in locations:
                j = f["offset"]
                d = by_name[f["support"]]+f["addend"]-v-j
                data = struct.pack("<i",d)
                require(read(p.text,v+j,4)!=data,"reject other complete descriptor groups")
                rejected.append(data.hex())
            others.append(dict(group=base,operands=rejected))
        require(others,"negative placements")
        controls.append(dict(id=row["id"],others=others))
    inputs = dict(templates=identities,baseline_sha256=Z["REGISTRY"],census=R["CENSUS"],lock=R["LOCK"],
                  groups={k:{R["display"](key):v for key,v in tab.items()} for k,tab in sets.items()},
                  bridges=bridges,fragments=enclosed,anchors=support,controls=controls)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==21 and
            json.loads(result["partial-comparison.json"])["all_fields"]=={"unresolved":0,"placed":179,"relocations":179},
            "complete raw table placements")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
