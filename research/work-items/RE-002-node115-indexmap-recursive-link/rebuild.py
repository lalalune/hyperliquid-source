"""Test the remaining IndexMap drops through disjoint recursive call chains."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
PREVIOUS = PACKET.parent/"RE-002-node115-indexmap-secondary-link"
X = runpy.run_path(str(PREVIOUS/"rebuild.py"))
N,C,D,Z,S,T,F,fields,digest,read,require = (X[k] for k in
    ("N","C","D","Z","S","T","F","fields","digest","read","require"))
REPORT = "a426340f31bf5f7c0397b1638ec359989c57618fd7fee5690c32e76cb1dedbaf"


def residual(p,args):
    p.compiled,old,templates,_ = N["residual"](p,args)
    parent = (X["PRIOR"]/"linked-comparison.json").read_bytes()
    previous = (PREVIOUS/"linked-comparison.json").read_bytes()
    require(digest(parent)==X["REPORT"] and digest(previous)==REPORT,"prior comparisons")
    done = {r["id"] for r in json.loads(previous)["records"]}
    omitted = set(json.loads(parent)["omitted"])-done
    missing = {v:r for v,r in old.items() if r["id"] in omitted}
    require(len(missing)==5 and len(p.rows)==312,"remaining callers")
    return missing,templates


def select(p,missing):
    # Both scans erase the complete set of registered drop callers.
    sites,_ = D["panic_sites"](p,compiled=p.compiled)
    starts = sorted(p.frames)
    dis = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    dis.detail = True

    @lru_cache(None)
    def profile(v):
        require(v in p.frames and v not in p.rows,"outside candidate")
        code = read(p.text,v,p.frames[v]-v)
        ops = list(dis.disasm(code,v))
        links = X["edges"](p,v)
        targets = [d for q,d in sorted((q,d) for d,addresses in links.items() for q in addresses)
                   if d!=p.imports["_Unwind_Resume"]]
        releases = [op.address-v for op in ops if op.mnemonic=="imul" and op.op_str.startswith("rsi, ")
                    and op.op_str.endswith(", 0x68")]
        steps = [op.address-v for op in ops if op.mnemonic=="add" and op.op_str.endswith(", 0x68")]
        return dict(va=v,length=len(code),sha256=digest(code),links=links,targets=targets,
                    release_scales=releases,increments=steps)

    # A second, disjoint 147-byte cleanup form saves RDI between
    # the two address loads. Verify it against established descriptor
    # pairs and the same panic slot before admitting the witness.
    known = {tuple(pair) for q,u,pair in sites}
    slots = {q+22+struct.unpack("<i",read(p.text,q+18,4))[0] for q,u,pair in sites}
    slot, = slots
    for u in p.by_length[147]:
        if u in p.rows:
            continue
        raw = read(p.text,u,147)
        for i in range(123):
            if raw[i:i+3]!=bytes.fromhex("488d3d") or raw[i+7:i+15]!=bytes.fromhex("eb0a4889fb488d3d") or raw[i+19:i+21]!=bytes.fromhex("ff15"):
                continue
            first,second,call = [u+i+j+4+struct.unpack_from("<i",raw,i+j)[0] for j in (3,15,21)]
            if (first,second) in known and call==slot:
                sites.append((u+i,u,[first,second]))
    _,calls,_ = S["external_refs"](p.text,p.rows,set(missing))
    parents,locations,groups = {},{},defaultdict(dict)
    for v,r in missing.items():
        direct = set()
        for q in calls[v]:
            u = starts[bisect_right(starts,q)-1]
            if u not in p.rows and q+5<=p.frames[u] and q in profile(u)["links"].get(v,[]):
                direct.add(u)
        parents[v] = sorted(direct)
        pending = [f for f in r["fields"] if f["basis"]=="trial"]
        if pending:
            # Discard the original two trial addresses. Both immediate
            # parents reach independent overflow sites with the same pair.
            require(len(pending)==2 and all(f["role"]=="location" for f in pending),"locations only")
            paths = [[(q,tuple(ids)) for q,u,ids in sites if u in profile(z)["targets"]] for z in parents[v]]
            require(len(paths)==2 and all(paths),"two independent paths to panic descriptors")
            pair, = {ids for path in paths for q,ids in path}
            for f,dst in zip(pending,pair):
                f.update(basis="direct",destination=dst,support=sorted({q for path in paths for q,ids in path}))
        pair = tuple(f["destination"] for f in r["fields"] if f["role"]=="location")
        require(len(pair)==2 and all(f["basis"]=="direct" for f in r["fields"]),"direct previous fields")
        locations[pair] = sorted({u for q,u,ids in sites if tuple(ids)==pair})
        require(r["length"] not in groups[pair],"distinct local frames")
        groups[pair][r["length"]] = v
        body = p.compiled[r["unlinked_sha256"]][2]
        require(sum(i.mnemonic=="imul" and i.op_str=="rsi, rax, 0x68" for i in dis.disasm(body,0))==2,
                "compiled release width")
    require(len(groups)==4,"four descriptor groups")
    choices,proofs = {},[]
    for pair,group in sorted(groups.items()):
        region = locations[pair]
        used = set()
        for v in group.values():
            used.update(parents[v])
        if set(group)=={300}:
            v = group[300]
            drop, = parents[v]
            require(profile(drop)["targets"][-1]==v and not profile(drop)["release_scales"],
                    "recursive single-element drop")
            # Separate sibling with the same three transfers, the same
            # panic locations and the same pair of 104-byte releases.
            sibling, = [u for u in region if len(profile(u)["targets"])==3 and
                        profile(u)["targets"][::2]==[drop,drop] and len(profile(u)["release_scales"])==2]
            helper = profile(sibling)["targets"][1]
            h = profile(helper)
            require(h["targets"].count(helper)==1 and h["targets"].count(drop)==3 and
                    len(h["release_scales"])>=2,"recursive vector release")
            choices[v] = drop,helper
            used.update([sibling,helper])
            kind = "repeated element and recursive vector"
        elif set(group)=={205}:
            v = group[205]
            # The two candidates walk adjacent elements. Only the vector
            # release also scales capacity twice and frees its allocation.
            drop, = [u for u in parents[v] if profile(u)["increments"] and not profile(u)["release_scales"]]
            helper, = [u for u in parents[v] if profile(u)["increments"] and len(profile(u)["release_scales"])==2]
            sibling, = [u for u in region if profile(u)["targets"]==[helper,helper]]
            inner, = [u for u in parents[v] if u in profile(drop)["targets"] and u in profile(helper)["targets"]]
            require(v in profile(inner)["targets"],"shared recursive child")
            choices[v] = drop,helper
            used.add(sibling)
            kind = "separate slice and vector releases"
        else:
            require(set(group)=={205,300},"one shared recursion group")
            small,large = group[205],group[300]
            iterator, = parents[large]
            calls0 = profile(iterator)["targets"]
            require(len(calls0)==4 and calls0[0]==large and calls0[1]==calls0[2] and
                    profile(iterator)["increments"],"iterator recursion")
            bridge,element = calls0[1],calls0[3]
            require(bridge in region and element in region,"matching panic references")
            repeated = profile(bridge)["targets"]
            require(repeated==profile(element)["targets"] and len(repeated)==4 and
                    repeated[0]==repeated[3]==bridge,"two independent recursive paths")
            segment,helper = repeated[1:3]
            require(segment in parents[small] and element in profile(segment)["targets"] and
                    profile(segment)["increments"],"segment recursion")
            require(profile(helper)["targets"]==[iterator] and len(profile(helper)["release_scales"])==2 and
                    all(len(profile(u)["release_scales"])==2 for u in (bridge,element)),"common release")
            choices[small] = segment,helper
            choices[large] = element,helper
            used.update([bridge,element,segment,helper])
            kind = "shared vector release"
        proofs.append(dict(locations=pair,kind=kind,roots=group,parents={v:parents[v] for v in group.values()},
                           matched_sites={q:u for q,u,ids in sites if tuple(ids)==pair and u in used},
                           witnesses=[profile(u) for u in sorted(used)]))
    return choices,proofs


def compare(args):
    p = S["Placement"](args.deps)
    missing,templates = residual(p,args)
    choices,proofs = select(p,missing)
    predicted,negative,controls = {},{},{}
    for v,(drop,helper) in sorted(choices.items()):
        r = missing[v]
        key = r["unlinked_sha256"]
        source,t = p.compiled[key],templates[key]
        links = list(r["fields"])
        require({j for j,_ in r["unresolved"]}==set([t["cleanup_offset"]]+t["normal_offsets"]),
                "all and only remaining transfer fields")
        for ref in source[3]:
            j,k,a,s = ref
            if j==t["cleanup_offset"]:
                links.append(F["field"](ref,"cleanup",helper,"outside recursive vector"))
            elif j in t["normal_offsets"]:
                links.append(F["field"](ref,"shared drop",drop,"outside element or slice"))
        predicted[v] = sorted(links,key=lambda x:x["offset"]),[]
        negative[v] = C["primary_negative"](p,source,dict(drop=drop),t)
        raw = read(p.text,helper,p.frames[helper]-helper)
        require(len(raw)!=t["length"],"different synthetic cleanup")
        negative[v].update(cleanup=helper,compiled_cleanup_length=t["length"],
                           compiled_cleanup_sha256=t["unlinked_sha256"],target_cleanup_length=len(raw),
                           target_cleanup_sha256=digest(raw))
    # Only after all predictions, retry the earlier unsuccessful helper
    # combinations and substitute every other recursively inferred target.
    all_targets = set(u for pair in choices.values() for u in pair)
    for v,r in sorted(missing.items()):
        t = templates[r["unlinked_sha256"]]
        tests = [t["cleanup_offset"]]+t["normal_offsets"]
        hist = Counter()
        for option in t["helpers"]:
            count = sum(struct.pack("<i",option["address" if j==tests[0] else "drop"]-j-v-4)==read(p.text,v+j,4)
                        for j in tests)
            hist[count] += 1
        alternatives = []
        for f in predicted[v][0]:
            j = f["offset"]
            if j not in tests:
                continue
            for alt in sorted(all_targets-{f["destination"]}):
                encoded = struct.pack("<i",alt-j-v-4)
                alternatives.append(dict(offset=j,other=alt,encoded=encoded.hex(),rejected=read(p.text,v+j,4)!=encoded))
        require(not hist[len(tests)] and all(x["rejected"] for x in alternatives),"all controls")
        controls[v] = dict(previous=hist,alternatives=alternatives)
    inputs = dict(baseline_sha256=Z["REGISTRY"],lock=D["LOCK"],census=D["CENSUS"],prior=REPORT,
                  witnesses=proofs,controls=controls,distinct_payloads=negative,caller_only=sorted(choices))
    result = Z["X"]["score"](p,p.compiled,predicted,[],inputs)
    require(not result["partial-code.bin"] and len(predicted)==5,"all five complete")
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
