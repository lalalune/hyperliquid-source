"""Cross-check IndexMap callers against panic descriptor pairs inside external payloads."""
import argparse
from collections import Counter,defaultdict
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


def candidates(p,args):
    compiled,old = C["previous"](p,args)
    linked,partial = [(PRIOR/(k+"-comparison.json")).read_bytes() for k in ("linked","partial")]
    require(digest(linked)==LINKED and digest(partial)==PARTIAL,"prior cleanup comparison")
    prior = json.loads(linked)
    earlier = {w["id"]:w for w in prior["records"]+json.loads(partial)["records"]}
    groups = defaultdict(list)
    for v,r in sorted(old.items()):
        if "unresolved" in r:
            groups[r["unlinked_sha256"]].append(v)
    selected = {}
    for length,count in [(205,17),(307,14),(306,10),(300,15),(303,15)]:
        key, = [key for key,g in groups.items() if len(compiled[key][2])==length and len(g)==count]
        t = C["template"](p,compiled[key])
        require(json.loads(json.dumps(t))==prior["templates"][key],"independent outside cleanup set")
        selected[length] = (groups[key],t,key)
    return compiled,old,selected,earlier


def relative(data,addr,j):
    return addr+j+4+struct.unpack_from("<i",data,j)[0]


def tags(p,source,t,stats,width):
    eligible = defaultdict(list)
    witnesses = {}
    for opt in t["helpers"]:
        v = opt["drop"]
        require(v not in p.rows and all(p.frames[v]<=a or r["end"]<=v for a,r in p.rows.items()),
                "outside payload")
        data = read(p.text,v,p.frames[v]-v)
        if width==205:
            # The external drop walks the same 112-byte entries and loads
            # both RawTable locations and the known jemalloc slot.
            require(source[2].count(bytes.fromhex("486bf070"))==2,"caller stride")
            if len(data)!=260 or data[26:33]!=bytes.fromhex("4883c3704c8b25"):
                continue
            if data[37:40]!=bytes.fromhex("4c8d35") or data[44:47]!=bytes.fromhex("4c8d2d"):
                continue
            if relative(data,v,33)!=p.imports["_rjem_sdallocx"] or data.count(bytes.fromhex("4883c370"))<2:
                continue
            offsets = [(40,47)]
        else:
            # Both copies of the compiled panic sequence must agree.
            require(width==307,"caller class")
            if len(data)!=345:
                continue
            offsets = []
            for j in (213,237):
                if (data[j:j+3]!=b"\x48\x8d\x3d" or data[j+7:j+12]!=b"\xeb\x07\x48\x8d\x3d"
                        or data[j+16:j+18]!=b"\xff\x15" or relative(data,v,j+18)!=stats["panic_slot"]):
                    continue
                offsets.append((j+3,j+12))
            if len(offsets)!=2:
                continue
        pairs = {tuple(relative(data,v,i) for i in off) for off in offsets}
        if len(pairs)!=1 or next(iter(pairs)) not in stats["pairs"]:
            continue
        pair, = pairs
        eligible[pair].append(opt)
        witnesses[v] = dict(length=len(data),digest=digest(data),offsets=offsets,pair=pair)
    return eligible,witnesses


def descriptor_groups(p,old,selected,compiled,stats):
    assigned,proof = {},{}
    for width in (205,307):
        group,t,key = selected[width]
        eligible,witnesses = tags(p,compiled[key],t,stats,width)
        bypair = defaultdict(list)
        for v in group:
            locs = [f for f in old[v]["fields"] if f["role"]=="location"]
            require(len(locs)==2 and all(f["basis"]=="direct" for f in locs),"bracketed caller pair")
            bypair[tuple(f["destination"] for f in locs)].append(v)
        require(len(witnesses)==len(eligible)==3 and bypair.keys()==eligible.keys(),"three independent pairs")
        evidence = []
        for pair,users in sorted(bypair.items()):
            opts = eligible[pair]
            require(len({opt["drop"] for opt in opts})==1,"one payload per location pair")
            delta = len(opts)-len(users)
            require(delta in (0,1),"ordered population")
            trials = []
            for skip in (range(len(opts)) if delta else [None]):
                choices = [item for i,item in enumerate(opts) if i!=skip]
                cost = sum(abs(opt["address"]-v) for opt,v in zip(choices,users,strict=True))
                trials.append((cost,skip,choices))
            trials.sort()
            require(len(trials)==1 or trials[0][0]<trials[1][0],"unique correspondence")
            for v,opt in zip(users,trials[0][2],strict=True):
                assigned[v] = opt
            evidence.append(dict(pair=pair,users=users,candidates=[q["address"] for q in opts],
                                 costs=[(cost,skip) for cost,skip,_ in trials]))
        proof[width] = dict(payloads=witnesses,groups=evidence)
    return assigned,proof


def neighboring(selected,assigned):
    left,a,_ = selected[306]
    right,b,_ = selected[300]
    step = (a["length"]+15)&~15
    twins = [(x,y) for x in a["helpers"] for y in b["helpers"] if y["address"]==x["address"]+step]
    require(step==208 and len(twins)==10,"adjacent 194 and 172 byte cleanups")
    src = [q for q in a["helpers"] if q["drop"] in {x["drop"] for x,y in twins}]
    dst = [q for q in b["helpers"] if q["drop"] in {y["drop"] for x,y in twins}]
    require(len(src)==17 and len(dst)==14,"external families")
    # Determine ranks from the 205-byte callers and from the separate
    # 303-byte family. Cross-check order against both levels of adjacency.
    ordered = []
    for width,group,opts in [(205,left,src),(303,right,dst)]:
        users,anchor,_ = selected[width]
        require(len(anchor["helpers"])==14 if width==303 else len(users)==17,"anchor population")
        if width==303:
            require(len(group)==len(users),"same number of paired monomorphizations")
            adjacent = [min(anchor["helpers"],key=lambda o:abs(v-o["address"])) for v in users]
            ranks = [anchor["helpers"].index(opt) for opt in adjacent]
            require(sorted(Counter(ranks).values())==[1]*13+[2],"same repeated member")
        else:
            adjacent = [assigned[v] for v in users]
            ranks = [min(range(len(users)),key=lambda i:abs(v-users[i])) for v in group]
            require(len(set(ranks))==len(group),"distinct 205-byte family anchors")
        ordered.append(dict(width=width,users=users,helper_ranks=ranks,
                            candidates=[q["address"] for q in opts]))
        require(sorted(ranks)==ranks,"caller order")
        for v,rank in zip(group,ranks,strict=True):
            opt = opts[rank]
            q = adjacent[rank] if width==205 else anchor["helpers"][rank]
            require(opt==min(opts,key=lambda o:abs(o["address"]-q["address"])) and
                    opt==min(opts,key=lambda o:abs(o["address"]-v)),"matching sibling and caller neighborhoods")
            assigned[v] = opt
    direct = [(v,w) for v in left for w in right if w-v==((306+15)&~15)]
    require(len(direct)==8 and all((assigned[v],assigned[w]) in twins for v,w in direct),
            "eight adjacent caller pairs map to adjacent cleanup pairs")
    return dict(twins=twins,caller_pairs=direct,orders=ordered)


def compare(args):
    p = S["Placement"](args.deps)
    compiled,old,selected,earlier = candidates(p,args)
    _,stats = D["panic_sites"](p,compiled)
    assigned,proof = descriptor_groups(p,old,selected,compiled,stats)
    neighbors = neighboring(selected,assigned)
    require(len(assigned)==56,"four target families")
    predictions,negative,controls = {},{},[]
    for v,opt in sorted(assigned.items()):
        w = old[v]
        source = compiled[w["unlinked_sha256"]]
        t = selected[w["length"]][1]
        require(w["id"] in earlier and
                ("unresolved" in earlier[w["id"]] or any(f["basis"]=="trial" for f in earlier[w["id"]]["fields"])),
                "no repeat independent credit")
        require(len(t["repeated"]) in (1,2),"outside transfer count")
        fields1 = list(w["fields"])
        require(all(f["basis"]=="direct" for f in fields1),"outside location anchors")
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
    inputs = dict(baseline_sha256=Z["REGISTRY"],census=D["CENSUS"],lock=D["LOCK"],previous=[LINKED,PARTIAL],
                  descriptors=proof,neighbors=neighbors,other_helpers=controls,distinct_payloads=negative)
    require(len(controls)==56 and all(test["rejected"] for test in controls),"alternate cleanup controls")
    inputs["caller_only"] = sorted(negative)
    result = Z["X"]["score"](p,compiled,predictions,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==56,"all proposed callers")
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
