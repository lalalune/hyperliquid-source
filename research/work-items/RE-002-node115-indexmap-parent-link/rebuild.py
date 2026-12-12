"""Test IndexMap cleanup transfers against common callers outside the measured FDE set."""
from bisect import bisect_right
import capstone
from capstone import x86_const as x86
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
STRIDE = PACKET.parent/"RE-002-node115-indexmap-stride-link"
SREPORT = "8d4ca9ba1849ce47be2c2b43000b64917ff9bbffb9bd203d1b9269ff08a79ed7"


def residual(p,args):
    compiled,old = C["previous"](p,args)
    done = set()
    for folder,expected in ((PRIOR,LINKED),(FAMILY,PREVIOUS),(STRIDE,SREPORT)):
        data = (folder/"linked-comparison.json").read_bytes()
        require(digest(data)==expected,"prior comparison")
        done.update(r["id"] for r in json.loads(data)["records"]
                    if all(f["basis"]=="direct" for f in r["fields"]))
    earlier = json.loads((PRIOR/"linked-comparison.json").read_bytes())
    unresolved = {v:r for v,r in old.items() if r["id"] not in done}
    require(len(unresolved)==16,"remaining drops")
    templates = {}
    for v,w in unresolved.items():
        if "unresolved" not in w:
            continue
        key = w["unlinked_sha256"]
        t = C["template"](p,compiled[key])
        require(json.loads(json.dumps(t))==earlier["templates"][key],"cleanup candidate set")
        templates[key] = t
    return compiled,unresolved,templates,earlier


def transfers(p,unresolved,templates):
    destinations = set(unresolved)
    for t in templates.values():
        destinations.update(q["address"] for q in t["helpers"])
    labels,calls,_ = S["external_refs"](p.text,p.rows,destinations)
    order = sorted(p.frames)
    parents = defaultdict(set)
    for dst,sites in calls.items():
        for site in sites:
            fn = order[bisect_right(order,site)-1]
            if site+5<=p.frames[fn]:
                parents[fn].add(dst)
    dec = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    dec.detail = True
    checked = {}
    for fn,dsts in sorted(parents.items()):
        if not dsts.intersection(unresolved):
            continue
        require(all(p.frames[fn]<=a or r["end"]<=fn for a,r in p.rows.items()),"disjoint outside parent")
        raw = read(p.text,fn,p.frames[fn]-fn)
        found = defaultdict(list)
        for ins in dec.disasm(raw,fn):
            if ins.mnemonic in ("call","jmp") and ins.size==5 and ins.operands[0].type==x86.X86_OP_IMM:
                dst = ins.operands[0].imm
                if dst in dsts:
                    require(ins.address in calls[dst],"independent relative transfer")
                    found[dst].append(ins.address)
        if found:
            checked[fn] = dict(found)
    return checked,labels,calls


def orphan(p,templates,earlier,labels,calls):
    t, = [t for t in templates.values() if t["length"]==120]
    grouping = earlier["assignments"]
    user = grouping["unpaired"]
    taken = {row["120"] for row in grouping["triples"]}
    free = [q["address"] for q in t["helpers"] if q["address"] not in taken]
    evidence = []
    for q in free:
        refs = sorted(set(labels[q]+calls[q]+[pos for pos,v in p.slots.items() if v==q]))
        evidence.append(dict(address=q,refs=refs))
    remaining, = [w["address"] for w in evidence if not w["refs"]]
    require(remaining==((p.frames[user]+15)&~15),"only unreferenced alias immediately follows caller")
    return user,remaining,evidence


def compare(args):
    p = S["Placement"](args.deps)
    compiled,unresolved,templates,earlier = residual(p,args)
    checked,labels,calls = transfers(p,unresolved,templates)
    free,sole,exclude = orphan(p,templates,earlier,labels,calls)
    sites,extra = C["more_sites"](p,compiled)
    anchors = defaultdict(list)
    for q,fn,pair in sites:
        anchors[fn].append((q,pair))
    predicted,proof,omitted,negative = {},{},{},{}
    for v,r in sorted(unresolved.items()):
        key = r["unlinked_sha256"]
        source = compiled[key]
        t = templates.get(key,{})
        opts = {h["address"]:h for h in t.get("helpers",[])}
        candidates = []
        for fn,targets in checked.items():
            if v not in targets:
                continue
            also = sorted(targets.keys()&opts.keys())
            if len(also)>1 or opts and not also:
                continue
            for site,pair in anchors[fn]:
                candidates.append(dict(parent=fn,edge=targets[v],location=site,pair=pair,
                                       cleanup=also[0] if also else None,
                                       cleanup_sites=targets[also[0]] if also else []))
        if v==free:
            require(not candidates and all(f["basis"]=="direct" for f in r["fields"]),"unpaired caller")
            dst = sole
            locs = [f["destination"] for f in r["fields"] if f["role"]=="location"]
        elif candidates:
            dst, = {w["cleanup"] for w in candidates}
            locs, = {tuple(w["pair"]) for w in candidates}
            if dst is not None and opts[dst]["drop"] in checked and v in checked[opts[dst]["drop"]]:
                omitted[r["id"]] = dict(reason="cyclic dependency",candidates=candidates)
                continue
        else:
            omitted[r["id"]] = dict(reason="no joint parent and descriptor pair")
            continue
        proposals = []
        proof[r["id"]] = candidates
        index = 0
        for f in r["fields"]:
            if f["role"]=="location":
                if f["basis"]=="trial":
                    f = dict(f,basis="direct",destination=locs[index],support=[w["location"] for w in candidates])
                require(f["destination"]==locs[index],"parent-compatible source location")
                index += 1
            proposals.append(f)
        if dst is not None:
            opt = opts[dst]
            for ref in source[3]:
                j,k,a,s = ref
                if j==t["cleanup_offset"]:
                    proposals.append(F["field"](ref,"cleanup",dst,t["unlinked_sha256"]))
                elif j in t["normal_offsets"]:
                    proposals.append(F["field"](ref,"shared drop",opt["drop"],[dst+i for i in t["repeated"]]))
            if opt["drop"] is not None:
                negative[r["id"]] = C["primary_negative"](p,source,opt,t)
        predicted[v] = sorted(proposals,key=lambda f:f["offset"]),[]
    controls = []
    for v,(proposed,_) in predicted.items():
        loc,other = [f for f in proposed if f["role"]=="location"]
        j = loc["offset"]
        wrong = struct.pack("<i",other["destination"]-v-j-4)
        require(wrong!=read(p.text,v+j,4),"swapped location")
        controls.append(dict(id=p.rows[v]["id"],offset=j,other=other["destination"],predicted=wrong.hex()))
    inputs = dict(swapped_locations=controls,baseline_sha256=Z["REGISTRY"],census=D["CENSUS"],lock=D["LOCK"],
                  previous=[LINKED,PREVIOUS,SREPORT],witnesses=proof,omitted=omitted,
                  unpaired=dict(user=free,helper=sole,alternatives=exclude),
                  distinct_payloads=negative,caller_only=sorted(negative))
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==8 and len(omitted)==8,
            "independent assignments")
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
