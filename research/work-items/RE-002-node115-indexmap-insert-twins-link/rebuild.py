"""Separate twin cleanup destinations using disjoint common insertion landmarks."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
O = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-insert-cleanup-link/rebuild.py"))
I,cleanup,tails,read_stack = (O[k] for k in ("I","cleanup","tails","read_stack"))
V,R,F,Z,S,T,digest,fields,require,read = (I[k] for k in ("V","R","F","Z","S","T","digest","fields","require","read"))


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return (w["crate"]=="indexmap" and "11insert_full17h" in w["source_symbol"] and
                (w["bytes"]==1076 or w["source_body_sha256"].startswith("d4de913636ee")))
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==2 and len(p.rows)==6,"two compiled layouts")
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
        require(len(drops[key])==(2 if len(body)==1076 else 3),"two or three cleanup transfers")
        reduced[key] = obj,t,body,ordinary
    index,sets,tables = I["clusters"](p,reduced)
    return compiled,ids,index,sets,tables,drops


def instructions(p,v):
    require(v in p.frames and v not in p.excluded,"disjoint unwind range")
    code = read(p.text,v,p.frames[v]-v)
    return code,list(p.md.disasm(code,v))


def signature(p,v):
    # Retain the full ordered set of addresses as well as every non-address
    # instruction byte. This is a comparison of unmeasured helpers only.
    code,ops = instructions(p,v)
    buf = bytearray(code)
    destinations = []
    for op in ops:
        for arg in op.operands:
            if arg.type==x86.X86_OP_MEM and arg.mem.base==x86.X86_REG_RIP:
                j = op.address-v+op.disp_offset
                require(op.disp_size==4,"four-byte displacement")
                destinations.append([j,op.address+op.size+arg.mem.disp])
                buf[j:j+4] = bytes(4)
    return dict(body=digest(buf),destinations=destinations)


def stride(p,v):
    code,ops = instructions(p,v)
    # Distinguish the nested buffer stride from the enclosing bucket width.
    (n,) = [op.operands[1].imm for op in ops if op.mnemonic=="add" and
            op.operands[1].type==x86.X86_OP_IMM and op.operands[1].imm in (56,64)]
    return n


def transfers(p,event):
    v = event["va"]
    code,ops = instructions(p,v)
    before = {op.address+op.size-v:op for op in ops}
    args = []
    for j,t in tails(p,event):
        prev = before[j]
        args.append(dict(offset=j,dst=t,argument=prev.mnemonic+" "+prev.op_str))
    require(len(args)==2 and args[0]["argument"].startswith("lea rdi, [rsp + ") and
            args[1]["argument"].startswith("mov rdi, qword ptr [rsp + "),"stack and pointer")
    return args


def reference(p,index,sets):
    # Bracket only in the run whose full sequence of outside slots increases.
    major = [g for g,events in sets.items() if len(events)>12]
    ordered = []
    for g in major:
        slots = [sets[g][v]["pair"] for v in sorted(sets[g])]
        if all(a[1]+8==b[1] for a,b in slots) and all(a[1][1]<b[1][1] for a,b in zip(slots,slots[1:])):
            ordered.append(g)
    first, = ordered
    require(len(major)==3,"three major runs")
    plans,proof = {},{}
    for v,row in p.rows.items():
        key = row["source"]["body_sha256"]
        g, = [g for g in major if min(sets[g])<v<max(sets[g])]
        events = sets[g]
        a = events[max(u for u in events if u<v)]
        b = events[min(u for u in events if u>v)]
        require(a["cluster"]==b["cluster"],"source path bracket")
        choices = sorted(s for s,t in p.got.items() if t in index[key]["14reserve_rehash"]["candidates"])
        item = dict(key=key,group=g,brackets=[a,b],options=choices,cluster=a["cluster"])
        if g==first:
            slot, = [s for s in choices if a["pair"][1][1]<s<b["pair"][1][1]]
            item["slot"] = slot
            (group,e), = [(grp,e) for grp in major for e in sets[grp].values() if e["pair"][1][1]==slot]
            require(group!=first and e["pair"][0][1]==slot-8,"independent paired insertion")
            calls = transfers(p,e)
            targets = [r["dst"] for r in calls]
            sigs = [signature(p,t) for t in targets]
            require(sigs[0]==sigs[1] and targets[0]!=targets[1],"equivalent distinct cleanup bodies")
            n = index[key]["8grow_one"]["width"]
            if n==56:
                n = stride(p,targets[0])
            require(n not in proof,"different payloads")
            proof[n] = dict(event=e,group=group,slot=slot,calls=calls,signature=sigs[0],
                            cleanup=[cleanup(p,t) for t in targets])
        plans[v] = item
    require(set(proof)=={56,64,192},"all three cleanup signatures")
    remote, = {q["group"] for q in proof.values()}
    require(all(d["group"]!=remote for d in plans.values()),"disjoint comparison")
    return major,first,remote,plans,proof


def landmarks(p,major,sets):
    # Transpose by rehash slot. Use the last repeated direct destination in
    # each outside caller. Keep only the unique longest common ordering.
    from itertools import combinations
    targets = {}
    for g in major:
        points = {}
        for event in sets[g].values():
            calls = tails(p,event)
            if len(calls)>=2 and calls[-2][1]==calls[-1][1]:
                s = event["pair"][-1][1]
                require(s not in points,"single event per slot")
                points[s] = dict(event=event,calls=calls,va=calls[-1][1])
        targets[g] = points
    common = set.intersection(*(set(x) for x in targets.values()))
    sequences = {g:sorted(common,key=lambda s:points[s]["va"]) for g,points in targets.items()}
    valid = []
    for size in range(len(common),0,-1):
        for seq in combinations(sequences[major[0]],size):
            if all([s for s in series if s in seq]==list(seq) for series in sequences.values()):
                valid.append(seq)
        if valid:
            break
    chain, = valid
    require(len(chain)>=4,"shared outside sequence")
    result = []
    spans = {}
    for g in major:
        points = targets[g]
        locs = [points[s]["va"] for s in chain]
        require(locs[-1]-locs[0]<32768,"local cleanup family")
        spans[g] = locs[0],locs[-1]
        result.append(dict(group=g,ordering=sequences[g],chain=chain,
                           points={s:points[s] for s in sorted(common)}))
    return spans,result
def landmarks_for_payload(p,major,remote,sets,proof,spans):
    # The other single outside two-call payload has a unique local match
    # and places a further bound on the two 120-byte pointer candidates.
    from itertools import permutations,product
    single, = [(e,calls[0][1]) for e in sets[remote].values() if
               len(calls:=tails(p,e))==2 and calls[0][1]==calls[1][1]]
    event,unique = single
    ref = signature(p,unique)
    sizes = {p.frames[x]-x for x in [unique]+[c["dst"] for q in proof.values() for c in q["calls"]]}
    details,resolved = [],{}
    for g in major:
        low,high = spans[g]
        options = defaultdict(list)
        for length in sorted(sizes):
            for t in sorted(p.by_length[length]):
                if t in p.excluded or max(abs(t-low),abs(t-high))>=65536:
                    continue
                sig = signature(p,t)
                if sig==ref:
                    options[0].append(t)
                for n,raw in proof.items():
                    if sig==raw["signature"]:
                        options[n].append(t)
        anchor, = options[0]
        require(anchor>high and (g!=remote or anchor==unique),"unique secondary landmark")
        # Preserve the complete order observed in the disjoint run. Include
        # every possible injection of matching signatures, even reversals.
        keys = sorted(proof)
        def order(bounds,extra,pairs):
            vector = [*bounds,extra]+[v for n in keys for v in pairs[n]]
            require(len(vector)==len(set(vector)),"distinct landmarks and twins")
            return sorted(range(len(vector)),key=vector.__getitem__)
        reference = order(spans[remote],unique,{n:[x["dst"] for x in proof[n]["calls"]] for n in keys})
        trials = []
        for pick in product(*(permutations(options[n],2) for n in keys)):
            assignment = dict(zip(keys,pick))
            sequence = order((low,high),anchor,assignment)
            trials.append(dict(pairs=assignment,sequence=sequence,agrees=sequence==reference))
        pairs, = [x["pairs"] for x in trials if x["agrees"]]
        if g==remote:
            require(all(list(pairs[n])==[x["dst"] for x in proof[n]["calls"]] for n in keys),
                    "disjoint roles")
        resolved[g] = pairs
        details.append(dict(group=g,candidates=options,pairs=pairs,anchor=anchor,trials=trials,reference=reference,
                            cleanup={v:cleanup(p,v) for values in options.values() for v in values}))
    return resolved,dict(secondary=event,signature=ref,groups=details)


def consumers(p,plans,first):
    from bisect import bisect_right
    incoming = {v:[] for v,d in plans.items() if d["group"]!=first and p.frames[v]-v==1076}
    require(len(incoming)==2,"two unordered duplicate insertions")
    _,calls,_ = S["external_refs"](p.text,{v:dict(end=p.frames[v]) for v in p.excluded},set(incoming))
    for v,proof in incoming.items():
        for q in sorted(calls[v]):
            u = p.frames_sorted[bisect_right(p.frames_sorted,q)-1]
            if u in p.excluded or q+5>p.frames[u]:
                continue
            direct,_,_,info = p.inspect(u)
            if (q-u,v) not in direct:
                continue
            helpers = [t for j,t in direct if t not in p.excluded and p.frames[t]-t==228]
            inner, = helpers
            other, = [t for j,t in direct if t not in p.excluded and p.frames[t]-t==351]
            require(inner in cleanup(p,other)["nested"],"associated container release")
            data,ops = instructions(p,inner)
            require(any(op.mnemonic=="imul" and op.op_str.endswith(", 0x38") for op in ops),
                    "56-byte enclosing bucket")
            proof.append(dict(caller=info,call=q-u,inner=cleanup(p,inner),outer=cleanup(p,other),
                              stride=stride(p,inner)))
        require(len(proof)>=3 and len({x["inner"]["va"] for x in proof})==1,"consistent outside owners")
    return incoming


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    compiled,ids,index,sets,tables,drops = sources(p,args)
    major,first,remote,plans,proof = reference(p,index,sets)
    spans,landmark = landmarks(p,major,sets)
    pairs,assignments = landmarks_for_payload(p,major,remote,sets,proof,spans)
    owners = consumers(p,plans,first)
    direct,controls = {},{}
    for v,row in sorted(p.rows.items()):
        a = plans[v]
        key = a["key"]
        g = a["group"]
        obj,t,body,refs = compiled[key]
        if g==first:
            n, = [n for n,r in proof.items() if r["slot"]==a["slot"]]
        else:
            n = owners[v][0]["stride"] if v in owners else 192
            a["slot"] = proof[n]["slot"]
            require(a["slot"] in a["options"],"compiled rehash helper")
        a["payload"] = n
        slot = a["slot"]
        I["prove"](p,a,index,sets)
        destinations = dict(zip(("17try_reserve_exact","13reserve_exact"),g))
        destinations.update({"14reserve_rehash":slot,"8grow_one":slot-8})
        links,tests = [],[]
        for ref in refs:
            j,k,add,s = ref
            matches = [r for r,h in index[key].items() if h["offset"]==j]
            if matches:
                role, = matches
                dst = destinations[role]
                links.append(F["field"](ref,role,dst,index[key][role]["source_sha256"]))
                options = set(index[key][role]["candidates"]) if k==4 else {
                    u for u,tgt in p.got.items() if tgt in index[key][role]["candidates"]}
                if role=="8grow_one":
                    options.update(s-8 for s in a["options"])
            elif j in {x["offset"] for x in drops[key]}:
                stack = read_stack(p,body,j)
                dst = pairs[g][n][int(not stack)]
                links.append(F["field"](ref,"payload cleanup",dst,dict(payload=n,stack=stack)))
                options = {u for group in assignments["groups"] for role,values in group["candidates"].items()
                           if role and (role==192)==(n==192) for u in values}
            else:
                links.append(V["link"](p,obj,ref,tables[a["cluster"]],None,{}))
                continue
            for alt in sorted(options-{dst}):
                disp = struct.pack("<i",alt+add-v-j)
                tests.append(dict(offset=j,other=alt,encoded=disp.hex(),rejected=read(p.text,v+j,4)!=disp))
        controls[v] = tests
        direct[v] = links,[]
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  helpers=index,synthetic=drops,observations=proof,landmarks=landmark,assignments=assignments,
                  owners=owners,plans=plans,ordered=[sets[first][v] for v in sorted(sets[first])],controls=controls)
    result = Z["X"]["score"](p,compiled,direct,[],inputs)
    # The growth slot can match even where the paired rehash slot does
    # not. Keep that failed prediction rather than accepting an alias.
    failed, = json.loads(result["partial-comparison.json"])["rejected"]
    require(failed["role"]=="14reserve_rehash" and failed["offset"]==874,"one rejected rehash")
    entry, = json.loads(result["partial-comparison.json"])["records"]
    (v,winner), = [(v,t) for v,tests in controls.items() for t in tests if not t["rejected"]]
    require(p.rows[v]["id"]==failed["id"]==entry["id"] and winner["offset"]==874 and
            p.got[winner["other"]]==p.got[failed["destination"]],"alias remains unresolved")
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
