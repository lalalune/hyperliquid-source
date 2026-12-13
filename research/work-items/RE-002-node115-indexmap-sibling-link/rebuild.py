"""Place the two duplicate full insertions by outside sibling call paths."""
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
P = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-unique-payload-link/rebuild.py"))
I = P["Y"]["I"]
V,R,F,Z,S,T,digest,fields,require,read = (I[k] for k in ("V","R","F","Z","S","T","digest","fields","require","read"))


def fingerprint(p,v):
    raw,ops = P["instructions"](p,v)
    shape = bytearray(raw)
    cleared,slots = [],[]
    for op in ops:
        for arg in op.operands:
            if arg.type==x86.X86_OP_MEM and arg.mem.base==x86.X86_REG_RIP:
                j = op.address-v+op.disp_offset
                require(op.disp_size==4,"RIP field")
                if op.mnemonic=="call":
                    slots.append([op.address-v,op.address+op.size+arg.mem.disp])
            elif arg.type==x86.X86_OP_IMM and op.mnemonic=="call":
                j = op.address-v+op.imm_offset
                require(op.imm_size==4,"call field")
            else:
                continue
            shape[j:j+4] = bytes(4)
            cleared.append(j)
    require(ops[-1].address+ops[-1].size==p.frames[v],"whole outside sibling")
    return dict(va=v,length=len(raw),sha256=digest(raw),fixed_sha256=digest(shape),cleared=cleared,slots=slots)


def paths(p,sets,plans):
    pending = {v for v,a in plans.items() if "ambiguous" in a}
    key, = {plans[v]["key"] for v in pending}
    first = {v:a["slot"] for v,a in plans.items() if a["key"]==key and "slot" in a}
    third = {e["va"]:e["pair"][1][1] for run in sets.values() for e in run.values()
             if e["pair"][1][1] in first.values()}
    require(len(pending)==len(first)==len(third)==2,"three disjoint pairs")
    lookup = P["callers"](p,pending|first.keys()|third.keys())
    wrappers = {}
    for v in first:
        site, = lookup[v]
        require(site["length"]==390,"unique intermediate wrapper")
        wrappers[v] = site
    via = P["callers"](p,[site["va"] for site in wrappers.values()])
    chains = {}
    for v in sorted(set(lookup) & (pending|first.keys()|third.keys())):
        sites = via[wrappers[v]["va"]] if v in first else lookup[v]
        candidates = []
        for site in sites:
            parent = site["va"]
            direct = p.inspect(parent)[0]
            for j,t in direct:
                if j<site["offset"] and t not in p.excluded and p.frames[t]-t==3186:
                    candidates.append(dict(parent=site,offset=j,sibling=fingerprint(p,t)))
        chain, = candidates
        if v in first:
            chain["wrapper"] = wrappers[v]
        chains[v] = chain
    require(len(chains)==6 and len({r["sibling"]["va"] for r in chains.values()})==6,"distinct siblings")
    require(len({r["sibling"]["fixed_sha256"] for r in chains.values()})==1,"one outside body family")
    positions, = {tuple(j for j,x in r["sibling"]["slots"]) for r in chains.values()}
    different, = [j for j in positions if len({dict(r["sibling"]["slots"])[j] for r in chains.values()})>1]
    require(different==170,"sole differing indirect call")
    mappings = []
    for group in (first,third):
        mapping = {}
        for v,slot in group.items():
            identity = dict(chains[v]["sibling"]["slots"])[different]
            mapping[identity] = slot
        require(len(mapping)==2 and len(set(mapping.values()))==2,"one-to-one reference")
        mappings.append(mapping)
    require(mappings[0]==mappings[1],"independent mappings agree")
    markers = {}
    for identity in mappings[0]:
        body,ops = P["instructions"](p,p.got[identity])
        markers[identity] = dict(target=p.got[identity],length=len(body),sha256=digest(body))
    for v in pending:
        marker = dict(chains[v]["sibling"]["slots"])[different]
        # Independent route through a second parent. It calls a short
        # sibling twice referenced by just one of the 707-byte marker
        # targets. No direct caller or sibling from the first path repeats.
        second = []
        for site in lookup[v]:
            if site["va"]==chains[v]["parent"]["va"]:
                continue
            for j,t in p.inspect(site["va"])[0]:
                if j>=site["offset"] or t in p.excluded or p.frames[t]-t!=121:
                    continue
                for identity,entry in markers.items():
                    refs = [u for u,q in p.inspect(entry["target"])[0] if q==t]
                    if len(refs)==2 and entry["length"]==707:
                        code,_ = P["instructions"](p,t)
                        second.append(dict(parent=site,offset=j,sibling=t,length=len(code),
                                           sha256=digest(code),identity=identity,marker_calls=refs))
        confirmation, = second
        require(confirmation["identity"]==marker,"second parent marker disagreement")
        chains[v]["confirmation"] = confirmation
        slot = mappings[0][marker]
        require(slot in plans[v]["ambiguous"],"candidate slot")
        plans[v].update(slot=slot,basis="two disjoint sibling mappings",marker=marker)
    require({plans[v]["slot"] for v in pending}==set(first.values()),"both layouts represented")
    return pending,dict(first=first,third=third,chains=chains,markers=markers,mappings=mappings)


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    compiled,ids = I["sources"](p,args)
    index,sets,tables = I["clusters"](p,compiled)
    plans = I["choose"](p,index,sets)
    pending,evidence = paths(p,sets,plans)
    predicted,controls = {},[]
    for v in sorted(pending):
        a = plans[v]
        I["prove"](p,a,index,sets)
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
                  controls=controls,siblings=evidence,helpers=index,plans=plans,runs=[dict(group=g,events=e) for g,e in sorted(sets.items())])
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(not result["partial-code.bin"],"two complete predictions")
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
