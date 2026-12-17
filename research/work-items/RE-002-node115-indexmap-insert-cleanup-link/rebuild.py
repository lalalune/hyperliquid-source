"""Rebuild full insertions independently of the swap-removal observations."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-insert-link/rebuild.py"))
V,R,F,Z,S,T,digest,fields,require,read = (I[k] for k in ("V","R","F","Z","S","T","digest","fields","require","read"))


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return (w["crate"]=="indexmap" and "11insert_full17h" in w["source_symbol"] and
                w["bytes"] in (1060,1258,1363))
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==4 and len(p.rows)==8,"four compiled layouts")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(len(p.excluded)==42 and p.rows.keys()<=p.excluded,"all insertions and removals excluded")
    reduced,drops = {},defaultdict(list)
    for key,(obj,t,body,refs) in compiled.items():
        ordinary = []
        for ref in refs:
            j,k,a,s = ref
            if k==4 and s.name!="_Unwind_Resume":
                o,d = p.resolve(obj,s)
                sec = o.get_section(d["st_shndx"])
                if "drop_in_place" in sec.name:
                    drops[key].append(dict(offset=j,source=T["report_name"](sec.name),
                                           length=len(sec.data()),sha256=digest(sec.data())))
                    continue
            ordinary.append(ref)
        require(len(drops[key])==3,"three cleanup transfers")
        reduced[key] = obj,t,body,ordinary
    index,sets,tables = I["clusters"](p,reduced)
    return compiled,ids,index,sets,tables,drops


def cleanup(p,v):
    require(v not in p.excluded,"outside FDE")
    raw = read(p.text,v,p.frames[v]-v)
    offsets,indirect,direct = [],[],[]
    for i in p.md.disasm(raw,v):
        if i.mnemonic=="mov" and i.op_str.startswith("rsi, qword ptr [") and (
                i.operands[1].mem.base not in (x86.X86_REG_RIP,x86.X86_REG_RSP)):
            offsets.append(i.operands[1].mem.disp)
        if i.mnemonic in ("call","jmp"):
            op = i.operands[0]
            if op.type==x86.X86_OP_MEM and op.mem.base==x86.X86_REG_RIP:
                indirect.append(i.address+i.size+op.mem.disp)
            if op.type==x86.X86_OP_IMM and op.imm in p.frames:
                direct.append(op.imm)
    return dict(va=v,length=len(raw),sha256=digest(raw),releases=offsets,slots=indirect,nested=direct)


def tails(p,event):
    v = event["va"]
    direct = p.inspect(v)[0]
    return [(j,t) for j,t in direct if j>=event["length"]-80]


def anchors(p,index,sets):
    # One unique reserve function and dynamic slot per layout. Infer the
    # cleanup signatures from the outside run sharing each complete slot pair.
    roles,proof = {},{}
    for key,methods in index.items():
        width = methods["8grow_one"]["width"]
        rehash, = methods["14reserve_rehash"]["candidates"]
        slot = p.slot_for(rehash)
        require(p.got[slot-8] in methods["8grow_one"]["candidates"],"compatible grow")
        (group,event), = [(g,e) for g,events in sets.items() for e in events.values()
                          if [s for j,s in e["pair"]]==[slot-8,slot]]
        calls = tails(p,event)
        require(len(calls) in (2,3),"outside cleanup transfers")
        targets = sorted({t for j,t in calls})
        forms = [cleanup(p,t) for t in targets]
        require(len({tuple(x["releases"]) for x in forms})==1 and len(forms)==(2 if width==192 else 1),
                "one release shape per width")
        if width==192:
            first,second = [event["va"]+j for j,t in calls]
            require(read(p.text,first-5,4)==bytes.fromhex("488d7c24") and
                    read(p.text,second-5,4)==bytes.fromhex("488b7c24") and
                    [t for j,t in calls]==targets,"stack and loaded pointer roles")
        roles[width] = group,slot,forms[0]
        proof[width] = dict(input=event,calls=calls,cleanup=forms)
    require(set(roles)=={96,120,160,192} and len({g for g,s,forms in roles.values()})==1,"comparison group")
    return roles,proof


def family(p,events,roles):
    # Locate each local collection of scalar cleanups from *other*
    # insertions with all three direct cleanup transfers in agreement.
    sites = []
    for event in events.values():
        calls = tails(p,event)
        if len(calls)==3 and len({t for j,t in calls})==1:
            sites.append(dict(va=event["va"],slot=event["pair"][1][1],calls=calls))
    require(len(sites)>=3,"outside insertion cleanup triples")
    candidates = defaultdict(dict)
    for width,(_,slot,reference) in roles.items():
        sizes = range(1,257)
        for n in sizes:
            for v in p.by_length[n]:
                if v in p.excluded or sum(abs(v-e["calls"][0][1])<32768 for e in sites)<3:
                    continue
                c = cleanup(p,v)
                if c["releases"]!=reference["releases"] or c["slots"]!=reference["slots"]:
                    continue
                if len(c["nested"])!=len(reference["nested"]):
                    continue
                candidates[width][v] = c
    for width,choices in candidates.items():
        require(len(choices)==(2 if width==192 else 1),f"outside signatures {width} {list(choices)}")
    require(candidates.keys()==roles.keys(),"complete group")
    small, = candidates[96].values()
    large, = candidates[120].values()
    require(large["nested"][-2:]==small["nested"]*2,"shared nested cleanup")
    return {width:sorted(choices) for width,choices in candidates.items()},dict(sites=sites,candidates=candidates)


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    compiled,ids,index,sets,tables,drops = sources(p,args)
    roles,proof = anchors(p,index,sets)
    groups = {}
    witnesses = []
    for g,events in sets.items():
        if any(min(events)<v<max(events) for v in p.rows):
            groups[g],details = family(p,events,roles)
            witnesses.append(dict(reserve=g,evidence=details))
    require(len(groups)==2,"two local groups")
    direct,trials,controls,brackets = {},{},{},{}
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj,t,body,refs = compiled[key]
        width = index[key]["8grow_one"]["width"]
        remote,slot,reference = roles[width]
        g, = [g for g in groups if min(sets[g])<v<max(sets[g])]
        events = sets[g]
        before = events[max(u for u in events if u<v)]
        after = events[min(u for u in events if u>v)]
        require(before["cluster"]==after["cluster"] and remote!=g,"outside bracket agreement")
        table = tables[before["cluster"]]
        brackets[v] = [before,after]
        destinations = dict(zip(("17try_reserve_exact","13reserve_exact"),g))
        destinations.update({"14reserve_rehash":slot,"8grow_one":slot-8})
        links,tests = [],[]
        for ref in refs:
            j,k,a,s = ref
            matches = [r for r,h in index[key].items() if h["offset"]==j]
            if matches:
                role, = matches
                dst = destinations[role]
                links.append(F["field"](ref,role,dst,index[key][role]["source_sha256"]))
                options = set(index[key][role]["candidates"]) if k==4 else {
                    u for u,tgt in p.got.items() if tgt in index[key][role]["candidates"]}
            elif j in {x["offset"] for x in drops[key]}:
                stack = read_stack(p,body,j)
                dst = groups[g][width][int(width==192 and not stack)]
                links.append(F["field"](ref,"payload cleanup",dst,dict(width=width,stack=stack)))
                if width==192:
                    links[-1]["basis"] = "trial"
                options = {v for group in groups.values() for v in group[width]}
                options.update(c["va"] for c in proof[width]["cleanup"])
            else:
                links.append(V["link"](p,obj,ref,table,None,{}))
                continue
            for alt in sorted(options-{dst}):
                disp = struct.pack("<i",alt+a-v-j)
                tests.append(dict(offset=j,other=alt,encoded=disp.hex(),rejected=read(p.text,v+j,4)!=disp))
        require(all(t["rejected"] for t in tests),"alternate destination matches")
        controls[v] = tests
        (direct if width!=192 else trials)[v] = links,[]
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  helpers=index,synthetic=drops,observations=proof,local=witnesses,brackets=brackets,
                  controls=controls)
    score = Z["X"]["score"]
    result = score(p,compiled,direct,[],inputs)
    for file,data in score(p,compiled,trials,[],{}).items():
        result["trial-"+file] = data
    require(not result["partial-code.bin"] and not result["trial-partial-code.bin"],"unexpected partials")
    return result


def read_stack(p,body,j):
    prev, = [i for i in p.md.disasm(body,0) if i.address+i.size==j-1]
    require(prev.mnemonic in ("lea","mov") and prev.op_str.startswith("rdi, "),"cleanup argument")
    return prev.mnemonic=="lea" and prev.op_str.startswith("rdi, [rsp + ")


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
