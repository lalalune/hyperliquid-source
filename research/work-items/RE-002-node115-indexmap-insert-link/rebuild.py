"""Place full insertions using paired grow and rehash references in three disjoint caller runs."""
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-unique-link/rebuild.py"))
V,A,R,F,Z,S,T,digest,fields,require,read = (U[k] for k in ("V","A","R","F","Z","S","T","digest","fields","require","read"))


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return (w["crate"]=="indexmap" and "11insert_full17h" in w["source_symbol"] and
                w["bytes"] in (1112,951,1026))
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==3 and len(p.rows)==8,"three compiled layouts")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(p.rows.keys()<=p.excluded,"observations exclude all measured callers")
    return compiled,ids


def helpers(p,item):
    obj,t,body,refs = item
    result = {}
    for j,k,a,s in refs:
        if k==2 or s.name in p.imports:
            continue
        x,y = p.resolve(obj,s)
        sec = x.get_section(y["st_shndx"])
        if "panicking" in sec.name:
            continue
        role, = [r for r in ("14reserve_rehash","8grow_one","17try_reserve_exact","13reserve_exact") if r in sec.name]
        try:
            hits = p.function(obj,s)[2]
        except ValueError:
            require(role=="8grow_one","callee candidates")
            hits = []
        result[role] = dict(offset=j,source_sha256=digest(sec.data()),source_length=len(sec.data()),
                            symbol=T["report_name"](sec.name),candidates=sorted(hits))
    require(len(result)==4,"four roles")
    ops = [(i.mnemonic,i.op_str) for i in p.md.disasm(body,0)]
    sizes = [int(arg[5:],0) for (prev,(name,arg)) in zip(ops,ops[1:]) if prev==("mov","ecx, 8")
             and name=="mov" and arg.startswith("r8d, ")]
    require(len(sizes)==2 and sizes[0]==sizes[1],"both reserve layout arguments")
    result["8grow_one"]["width"] = sizes[0]
    return result


def clusters(p,compiled):
    U["outside"](p)
    index = {key:helpers(p,item) for key,item in compiled.items()}
    inner,outer = ("17try_reserve_exact","13reserve_exact")
    hits = [set.intersection(*(set(h[r]["candidates"]) for h in index.values())) for r in (inner,outer)]
    sets = defaultdict(dict)
    for slot,callers in sorted(p.indirect.items()):
        for v in sorted(callers):
            direct,indirect,locations,info = p.inspect(v)
            reserves = [(j,t) for j,t in direct if t in hits[0]|hits[1]]
            if len(reserves)!=2 or not all(t in options for (j,t),options in zip(reserves,hits)):
                continue
            transfers = [(j,s) for j,s in indirect if s==slot or
                         p.got.get(s) in p.frames and p.frames[p.got[s]]-p.got[s]==100]
            if len(transfers)!=2 or transfers[1][1]!=slot:
                continue
            if len(locations)<6:
                continue
            group = tuple(t for j,t in reserves)
            sets[group][v] = dict(info,pair=transfers,reserves=reserves)
    # Recover location components independently of all 33 full/unique insertions and nine removals.
    excluded = {v:dict(end=p.frames[v]) for v in p.excluded-p.rows.keys()}
    edges,external,calls,tables,components,bridges,enclosed = A["groups"](p,R["PATHS"],excluded)
    for group,events in sorted(sets.items()):
        for v,e in sorted(events.items()):
            roots = {components[d] for q,d in external[v]}
            e["cluster"], = roots
    return index,sets,tables


def choose(p,index,sets):
    plans = {}
    ordered = []
    for group,events in sorted(sets.items()):
        if len(events)<12:
            continue
        seq = [events[v]["pair"] for v in sorted(events)]
        if all(a[1]+8==b[1] for a,b in seq) and all(a[1][1]<b[1][1] for a,b in zip(seq,seq[1:])):
            ordered.append(group)
        for v,row in sorted(p.rows.items()):
            if not min(events)<v<max(events):
                continue
            before = events[max(u for u in events if u<v)]
            after = events[min(u for u in events if u>v)]
            require(before["cluster"]==after["cluster"],"local source descriptors")
            key = row["source"]["body_sha256"]
            rehash = index[key]["14reserve_rehash"]
            options = sorted(s for s,d in p.got.items() if d in rehash["candidates"])
            require(v not in plans,"one surrounding run")
            plans[v] = dict(brackets=[before["va"],after["va"]],group=group,options=options,
                            cluster=before["cluster"],key=key)
    first, = ordered
    by_body = defaultdict(list)
    for v,a in plans.items():
        if a["group"]!=first:
            continue
        left,right = (sets[first][u]["pair"][1][1] for u in a["brackets"])
        slot, = [s for s in a["options"] if left<s<right]
        a["slot"] = slot
        a["basis"] = "surrounding pair order"
        by_body[a["key"]].append(slot)
    for v,a in plans.items():
        if a["group"]==first:
            continue
        events = sets[a["group"]]
        used = {p.got[e["pair"][1][1]] for e in events.values()}
        choices = [s for s in by_body[a["key"]] if p.got[s] not in used]
        if len(choices)==1:
            a["slot"], = choices
            a["basis"] = "same single layout and unused rehash"
        else:
            require(len(choices)==2,"equal layouts remain ambiguous")
            a["ambiguous"] = choices
    require(len(plans)==8 and sum("slot" in a for a in plans.values())==6,"six independent placements")
    return plans


def prove(p,a,index,sets):
    slot = a["slot"]
    # Demand a separate complete insertion matching both slots in the third run.
    events = [e for group,ev in sets.items() if group!=a["group"] for e in ev.values() if e["pair"][1][1]==slot]
    require(events and all(e["pair"][0][1]==slot-8 for e in events),"outside paired reference")
    spec = index[a["key"]]["8grow_one"]
    dest = p.got[slot-8]
    data = read(p.text,dest,p.frames[dest]-dest)
    op = [(i.mnemonic,i.op_str) for i in p.md.disasm(data,0)]
    width, = [int(arg[5:],0) for name,arg in op if name=="mov" and arg.startswith("r9d, ")]
    require(width==spec["width"] and ("mov","r8d, 8") in op,"grow layout")
    a["grow"] = dict(va=dest,length=len(data),sha256=digest(data),width=width,
                     source_shape=dest in spec["candidates"],witnesses=[e["va"] for e in events])
    if dest not in spec["candidates"]:
        require(spec["source_length"]!=len(data),"different grow shape")


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    compiled,ids = sources(p,args)
    index,sets,tables = clusters(p,compiled)
    plans = choose(p,index,sets)
    predicted,controls = {},[]
    for v,a in sorted(plans.items()):
        if "slot" not in a:
            continue
        prove(p,a,index,sets)
        key = a["key"]
        obj,t,body,refs = compiled[key]
        destinations = dict(zip(("17try_reserve_exact","13reserve_exact"),a["group"]))
        destinations.update({"14reserve_rehash":a["slot"],"8grow_one":a["slot"]-8})
        links = []
        for ref in refs:
            j,k,addend,s = ref
            roles = [r for r,h in index[key].items() if h["offset"]==j]
            if not roles:
                links.append(V["link"](p,obj,ref,tables[a["cluster"]],None,{}))
                continue
            r, = roles
            d = destinations[r]
            links.append(F["field"](ref,r,d,index[key][r]["source_sha256"]))
            if k==4:
                options = set(index[key][r]["candidates"])
            else:
                options = {s-(8 if r=="8grow_one" else 0) for s in a["options"]}
            for alt in sorted(options-{d}):
                disp = struct.pack("<i",alt+addend-v-j)
                controls.append(dict(va=v,offset=j,other=alt,encoded=disp.hex(),rejected=read(p.text,v+j,4)!=disp))
        predicted[v] = links,[]
    require(all(t["rejected"] for t in controls),"alternate placements")
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  controls=controls,helpers=index,plans=plans,runs=[dict(group=g,events=e) for g,e in sorted(sets.items())])
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(not result["partial-code.bin"],"six complete predictions")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("new",type=Path)
    parser.add_argument("archives",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
