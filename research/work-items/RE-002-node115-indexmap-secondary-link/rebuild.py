"""Test late IndexMap callers by their siblings and bridge functions."""
import argparse
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
PRIOR = PACKET.parent/"RE-002-node115-indexmap-parent-link"
N = runpy.run_path(str(PRIOR/"rebuild.py"))
C,D,Z,S,T,F,fields,digest,read,require = (N[k] for k in ("C","D","Z","S","T","F","fields","digest","read","require"))
REPORT = "236ac3ee2d2a09b21c9d9fdef2fe5a737c1f1d1614d8d1c028d071aa77970d31"


def edges(p,v):
    if v not in p.frames or any(not (p.frames[v]<=a or r["end"]<=v) for a,r in p.rows.items()):
        return {}
    dec = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    dec.detail = True
    trans = {}
    for ins in dec.disasm(read(p.text,v,p.frames[v]-v),v):
        if ins.mnemonic in ("call","jmp") and ins.size==5 and ins.operands[0].type==capstone.x86_const.X86_OP_IMM:
            dst = ins.operands[0].imm
            if dst in p.frames:
                trans.setdefault(dst,[]).append(ins.address)
    return trans


def witnesses(p,missing,templates,earlier):
    candidates = {o["address"] for t in templates.values() for o in t["helpers"]}
    labels,calls,_ = S["external_refs"](p.text,p.rows,candidates|set(missing))
    prior = {int(r["id"].split("-")[-1],16):r for r in earlier["records"]}
    sites,_ = D["panic_sites"](p,compiled=p.compiled)
    starts = sorted(p.frames)
    proofs = {}
    choices = {}
    for v,r in sorted(missing.items()):
        t = templates[r["unlinked_sha256"]]
        if t["length"]!=86:
            continue
        parents = sorted({starts[bisect_right(starts,q)-1] for q in calls[v]})
        paths = []
        for parent in parents:
            first = edges(p,parent)
            if v not in first:
                continue
            for bridge,sites0 in first.items():
                if p.frames[bridge]-bridge!=417:
                    continue
                second = edges(p,bridge)
                for drop in sorted({item["drop"] for item in t["helpers"]} & second.keys()):
                    if v in edges(p,drop):
                        continue
                    compatible = [item for item in t["helpers"] if item["drop"]==drop]
                    direct = [item for item in compatible if item["address"] in second]
                    entry = dict(parent=parent,parent_sites=first[v],bridge=bridge,bridge_sites=sites0,
                                 drop=drop,drop_sites=second[drop])
                    if direct:
                        candidate, = direct
                        loc, = [(q,pair) for q,fn,pair in sites if fn==bridge]
                        entry.update(kind="paired external calls",location=loc,
                                     cleanup_sites=second[candidate["address"]])
                    else:
                        next_start = (p.frames[v]+15)&~15
                        twin = prior.get(next_start)
                        if twin and twin["length"]==247 and all(f["basis"]=="direct" for f in twin["fields"]):
                            sibling, = [f["destination"] for f in twin["fields"] if f["role"]=="cleanup"]
                            candidate, = [item for item in compatible if (p.frames[item["address"]]+15)&~15==sibling]
                            entry.update(kind="adjacent siblings",sibling=next_start,cleanup_sibling=sibling)
                        else:
                            unused = [item for item in t["helpers"] if not labels[item["address"]] and
                                      not calls[item["address"]] and item["address"] not in p.slots.values()]
                            candidate, = unused
                            if candidate not in compatible:
                                continue
                            entry.update(kind="sole unreferenced cleanup",aliases=len(t["helpers"]))
                    entry["cleanup"] = candidate["address"]
                    paths.append(entry)
                    require(choices.setdefault(v,candidate)==candidate,"consistent bridge witnesses")
        if paths:
            proofs[r["id"]] = paths
    return choices,proofs


def compare(args):
    p = S["Placement"](args.deps)
    p.compiled,old,templates,earlier = N["residual"](p,args)
    report = (PRIOR/"linked-comparison.json").read_bytes()
    require(digest(report)==REPORT,"prior results")
    missing = {v:r for v,r in old.items() if r["id"] in json.loads(report)["omitted"]}
    require(len(missing)==8,"eight remaining callers")
    choices,proofs = witnesses(p,missing,templates,earlier)
    predicted,negative = {},{}
    for v,opt in sorted(choices.items()):
        r = missing[v]
        key = r["unlinked_sha256"]
        source,t = p.compiled[key],templates[key]
        fields1 = []
        n = 0
        for f in r["fields"]:
            if f["basis"]=="trial":
                require(f["role"]=="location","expected trial")
                site,pair = proofs[r["id"]][0]["location"]
                f = dict(f,basis="direct",support=[site],destination=pair[n])
                n += 1
            fields1.append(f)
        for ref in source[3]:
            j,k,a,s = ref
            if j==t["cleanup_offset"]:
                fields1.append(F["field"](ref,"cleanup",opt["address"],t["unlinked_sha256"]))
            elif j in t["normal_offsets"]:
                fields1.append(F["field"](ref,"shared drop",opt["drop"],[opt["address"]+i for i in t["repeated"]]))
        predicted[v] = sorted(fields1,key=lambda f:f["offset"]),[]
        negative[r["id"]] = C["primary_negative"](p,source,opt,t)
    # Count every previously compatible cleanup after all choices are fixed.
    control = {}
    for v,r in sorted(missing.items()):
        t = templates[r["unlinked_sha256"]]
        tests = [t["cleanup_offset"]]+t["normal_offsets"]
        hist = Counter()
        for helper in t["helpers"]:
            match = 0
            for j in tests:
                dest = helper["address" if j==t["cleanup_offset"] else "drop"]
                match += struct.pack("<i",dest-j-v-4)==read(p.text,v+j,4)
            hist[match] += 1
        control[r["id"]] = dict(fields=len(tests),histogram=hist,combinations=len(t["helpers"]))
    require(len(choices)==3 and all(data["histogram"][data["fields"]]==int(key in proofs)
                                   for key,data in control.items()),"all alternate combinations")
    inputs = dict(baseline_sha256=Z["REGISTRY"],lock=D["LOCK"],census=D["CENSUS"],prior=REPORT,
                  witnesses=proofs,controls=control,distinct_payloads=negative,caller_only=sorted(negative))
    result = Z["X"]["score"](p,p.compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==3,"complete callers")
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
