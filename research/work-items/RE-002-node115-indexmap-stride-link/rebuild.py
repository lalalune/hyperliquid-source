"""Disambiguate repeated Vec drop sites by caller stride and external FDE families."""
import capstone
from capstone import x86_const as x86
from itertools import combinations
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
PRIOR = PACKET.parent/"RE-002-node115-indexmap-cleanup-link"
C = runpy.run_path(str(PRIOR/"rebuild.py"))
D,Z,S,T,F,fields,digest,read,require = (C[k] for k in ("D","Z","S","T","F","fields","digest","read","require"))
LINKED = "e466e36fe137decd1c0da054417fe83896f442c707c643ff7f4f8c5fda196fcc"
PARTIAL = "08864b6dc4631f4a0144c4f75d00b393d01f32dad3b595f084f93663099a5240"

FAMILY = PACKET.parent/"RE-002-node115-indexmap-drop-family-link"
PREVIOUS = "b43171f0752665f9f3400b1ef400bc4bf290f078359cfdda03344889bdeb6b5b"


def candidates(p,args):
    compiled,old = C["previous"](p,args)
    linked,partial = [(PRIOR/(k+"-comparison.json")).read_bytes() for k in ("linked","partial")]
    prev = (FAMILY/"linked-comparison.json").read_bytes()
    require(digest(linked)==LINKED and digest(partial)==PARTIAL and digest(prev)==PREVIOUS,"prior results")
    known = {w["id"] for w in json.loads(prev)["records"]}
    prior = json.loads(linked)
    earlier = {w["id"]:w for w in prior["records"]+json.loads(partial)["records"]}
    groups = defaultdict(list)
    for v,r in sorted(old.items()):
        if "unresolved" in r and r["id"] not in known:
            groups[r["unlinked_sha256"]].append(v)
    selected = {}
    for length,count in [(205,11),(213,15),(213,10),(213,7)]:
        key, = [key for key,g in groups.items() if len(compiled[key][2])==length and len(g)==count]
        t = C["template"](p,compiled[key])
        require(json.loads(json.dumps(t))==prior["templates"][key] and len(t["repeated"])==1,
                "independent outside cleanup set")
        size = stride(compiled[key][2])
        require(size not in selected,"distinct strides")
        for v in groups[key]:
            w = earlier[old[v]["id"]]
            require("unresolved" in w or any(f["basis"]=="trial" for f in w["fields"]),"uncredited caller")
        selected[size] = key,groups[key],t
    return compiled,old,selected


def stride(code):
    # Both deallocation paths encode the same entry width. Extract the
    # compiler's multiply or shift and scaled add from the unlinked source.
    dec = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    dec.detail = True
    ins = list(dec.disasm(code,0))
    widths = []
    for i,x in enumerate(ins):
        if x.mnemonic=="imul" and x.op_str.startswith("rsi, rax, "):
            widths.append(x.operands[2].imm)
        if x.mnemonic=="shl" and x.op_str.startswith("rax, "):
            y = ins[i+1]
            require(y.mnemonic=="lea" and y.op_str.startswith("rsi, [rax + rax*"),"scaled stride")
            widths.append((1<<x.operands[1].imm)*(1+y.operands[1].mem.scale))
    require(len(widths)==2 and widths[0]==widths[1],"matching entry widths")
    return widths[0]


def outside(p,v,width):
    if any(not (p.frames[v]<=a or r["end"]<=v) for a,r in p.rows.items()):
        return None
    raw = read(p.text,v,p.frames[v]-v)
    dec = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    dec.detail = True
    blob = bytearray(raw)
    refs,steps = [],[]
    consumed = 0
    for ins in dec.disasm(raw,v):
        consumed += ins.size
        if ins.mnemonic=="add" and ins.operands[-1].type==x86.X86_OP_IMM and ins.operands[-1].imm==width:
            steps.append(ins.address-v)
        if ins.mnemonic=="lea" and ins.operands[-1].mem.disp==width:
            steps.append(ins.address-v)
        for op in ins.operands:
            if op.type==x86.X86_OP_MEM and op.mem.base==x86.X86_REG_RIP:
                j = ins.address-v+ins.disp_offset
                require(ins.disp_size==4,"RIP field")
            elif op.type==x86.X86_OP_IMM and ins.mnemonic in ("call","jmp") and ins.imm_size==4 and not v<=op.imm<p.frames[v]:
                j = ins.address-v+ins.imm_offset
            else:
                continue
            dst = v+j+4+struct.unpack_from("<i",raw,j)[0]
            refs.append((j,dst))
            blob[j:j+4] = bytes(4)
    if consumed!=len(raw) or not steps or not any(q==p.imports["_rjem_sdallocx"] for j,q in refs):
        return None
    return dict(address=v,length=len(raw),sha256=digest(raw),normalized_sha256=digest(blob),
                stride_offsets=steps,fields=refs)


def choose_group(p,old,width,group,t):
    users = defaultdict(list)
    for v in group:
        refs = [f for f in old[v]["fields"] if f["role"]=="location"]
        require(len(refs)==2 and all(f["basis"]=="direct" for f in refs),"independent descriptors")
        users[tuple(f["destination"] for f in refs)].append(v)
    profiles = defaultdict(list)
    for v in sorted({q["drop"] for q in t["helpers"]}):
        info = outside(p,v,width)
        if info:
            info["cleanups"] = [q["address"] for q in t["helpers"] if q["drop"]==v]
            profiles[info["normalized_sha256"]].append(info)
    # Require a matching distinct payload for each independently identified
    # location pair. Minimize the total missing/excess clone population.
    cohorts = [vv for k,vv in sorted(users.items())]
    rankings = []
    for key,profile in profiles.items():
        if len(profile)!=len(cohorts):
            continue
        err = sum(abs(len(item["cleanups"])-len(uu)) for item,uu in zip(profile,cohorts,strict=True))
        rankings.append((err,key))
    rankings.sort()
    require(rankings and (len(rankings)==1 or rankings[0][0]<rankings[1][0]),"distinct cohort size signature")
    layout = profiles[rankings[0][1]]
    assigned = {}
    order = []
    for users0,item in zip(cohorts,layout,strict=True):
        choices = item["cleanups"]
        if len(choices)<len(users0):
            require(len(choices)+1==len(users0),"single shared clone")
            gaps = [(b-a,i) for i,(a,b) in enumerate(zip(users0,users0[1:]))]
            gaps.sort()
            require(gaps[0][0]<gaps[1][0],"unique tightly grouped callers")
            i = gaps[0][1]
            choices = choices[:i+1]+choices[i:]
        costs = sorted((sum(abs(q-v) for q,v in zip(combo,users0,strict=True)),combo)
                       for combo in combinations(choices,len(users0)))
        require(costs and (len(costs)==1 or costs[0][0]<costs[1][0]),"unique ordered cleanup assignment")
        for v,q in zip(users0,costs[0][1],strict=True):
            opt, = [candidate for candidate in t["helpers"] if candidate["address"]==q]
            require(opt["drop"]==item["address"],"payload identity")
            assigned[v] = opt
        order.append(dict(callers=users0,alternatives=costs))
    return assigned,dict(profiles=profiles,rankings=rankings,order=order)


def crosscheck(p,proof):
    winners = {width:ev["profiles"][ev["rankings"][0][1]] for width,ev in proof.items()}
    require(set(winners)=={96,120,160,192},"strides")
    # The shorter two strides share the same additional direct callee in
    # both overlapping cohorts. The longer two have only an allocator slot.
    shared = []
    for i,j in ((0,0),(2,1)):
        left,right = winners[96][i],winners[120][j]
        dest = left["fields"][1][1]
        require([q for off,q in right["fields"][1:4]]==[dest]*3 and dest in p.frames and
                all(p.frames[dest]<=a or r["end"]<=dest for a,r in p.rows.items()),"disjoint common callee")
        for item in (left,right):
            for off,q in item["fields"]:
                if q==dest:
                    require(read(p.text,item["address"]+off-1,1)==bytes([0xe8]),"direct calls")
        shared.append(dict(address=dest,length=p.frames[dest]-dest,
                           sha256=digest(read(p.text,dest,p.frames[dest]-dest))))
    for item in winners[160]+winners[192]:
        require([q for off,q in item["fields"]]==[p.imports["_rjem_sdallocx"]],"sole allocator reference")
    return shared


def compare(args):
    p = S["Placement"](args.deps)
    compiled,old,selected = candidates(p,args)
    predictions,negative,proof = {},{},{}
    controls = []
    for width,(key,group,t) in selected.items():
        assignment,proof[width] = choose_group(p,old,width,group,t)
        for v,opt in assignment.items():
            w = old[v]
            source = compiled[key]
            fields1 = list(w["fields"])
            va = opt["address"]
            for ref in source[3]:
                j,k,a,s = ref
                if j==t["cleanup_offset"]:
                    fields1.append(F["field"](ref,"cleanup",va,t["unlinked_sha256"]))
                elif j in t["normal_offsets"]:
                    fields1.append(F["field"](ref,"shared drop",opt["drop"],[va+i for i in t["repeated"]]))
            predictions[v] = sorted(fields1,key=lambda f:f["offset"]),[]
            negative[w["id"]] = C["primary_negative"](p,source,opt,t)
            other = min((q for q in t["helpers"] if q!=opt),key=lambda q:abs(v-q["address"]))
            j = t["cleanup_offset"]
            raw = struct.pack("<i",other["address"]-j-v-4)
            controls.append(dict(id=w["id"],offset=j,alternate=other["address"],predicted=raw.hex(),
                                 rejected=raw!=read(p.text,v+j,4)))
    require(len(controls)==43 and all(test["rejected"] for test in controls),"different cleanup")
    inputs = dict(shared_callees=crosscheck(p,proof),baseline_sha256=Z["REGISTRY"],census=D["CENSUS"],lock=D["LOCK"],previous=[LINKED,PARTIAL,PREVIOUS],
                  strides=proof,other_helpers=controls,distinct_payloads=negative,caller_only=sorted(negative))
    result = Z["X"]["score"](p,compiled,predictions,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==43,"complete callers")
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
