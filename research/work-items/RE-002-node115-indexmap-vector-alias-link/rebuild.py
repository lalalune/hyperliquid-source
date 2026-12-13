"""Predict vector insertion targets using local alias classes and outside loop strides."""
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
P = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-unique-payload-link/rebuild.py"))
Y = P["Y"]
contiguous = P["contiguous"]
W = Y["I"]["U"]
V = W["V"]
instructions = Y["instructions"]
A,R,F,Z,S,T,digest,fields,require,read = (V[k] for k in ("A","R","F","Z","S","T","digest","fields","require","read"))
RAW = R["RAW"]


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return w["crate"]=="indexmap" and "insert_unique" in w["source_symbol"] and w["bytes"]==1018
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==1 and len(p.rows)==2,"two unique insertions")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(p.rows.keys()<=p.excluded,"observations exclude all measured callers")
    return compiled,ids


def strides(p,targets):
    incoming = P["callers"](p,targets)
    wrappers = [r["va"] for records in incoming.values() for r in records if r["length"]==136]
    wrapper, = wrappers
    outside = P["callers"](p,wrappers)
    evidence = {}
    for v in targets:
        records = incoming[v]
        require(records,"independent direct consumers")
        for record in records:
            _,ops = instructions(p,record["va"])
            later = [i for i in ops if record["offset"]<i.address-record["va"]<record["offset"]+135]
            if record["va"]==wrapper:
                require(contiguous(later,["imul rax, rdi, 0x38","add rax, qword ptr [rcx + 8]"]),
                        "56-byte bucket stride")
                parent, = outside[wrapper]
                _,ops = instructions(p,parent["va"])
                later = [i for i in ops if parent["offset"]<i.address-parent["va"]<parent["offset"]+145]
                require(later[0].op_str=="r14, rax" and contiguous(later,
                        ["mov r13, qword ptr [r14 + 0x10]","cmp r13, qword ptr [r14]"]) and
                        contiguous(later,["mov rcx, qword ptr [r14 + 8]","mov rdx, r13","shl rdx, 6"]) and
                        contiguous(later,["mov dword ptr [rcx + rdx + 0x3c], eax",
                                          "inc r13","mov qword ptr [r14 + 0x10], r13"]),
                        "append with 64-byte payload")
                record.update(parent=parent,stride=64)
            else:
                strides = [i.address-record["va"] for i in later if i.mnemonic=="imul" and i.op_str.endswith(", 0x38")]
                require(len(strides)==2 and any(i.mnemonic=="add" and i.op_str.endswith(", 0x38")
                       and i.address-record["va"]>strides[-1] for i in later),"outer and nested 56-byte strides")
                record.update(multiplies=strides,stride=56)
        n, = {r["stride"] for r in records}
        evidence[v] = dict(stride=n,records=records)
    require({x["stride"] for x in evidence.values()}=={56,64},"two vector layouts")
    return evidence


def classes(p,sets,g):
    # A grow slot need not be adjacent to the rehash slot used in this run.
    # Test this on the complete disjoint population, before any prediction.
    by_target = defaultdict(list)
    for v,e in sorted(sets[g].items()):
        grow,rehash = [s for j,s in e["pair"]]
        require(p.got[grow+8]==p.got[rehash],"rehash alias identity")
        by_target[p.got[rehash]].append(e)
    duplicates = {t:events for t,events in by_target.items() if len(events)>1}
    require(sorted(map(len,duplicates.values()))==[2,5],"two repeated disjoint targets")
    for t,events in duplicates.items():
        declared = {e["pair"][0][1]+8 for e in events}
        require(declared=={s for s,x in p.got.items() if x==t},"all aliases participate")
        selected, = {e["pair"][1][1] for e in events}
        require(selected in declared,"one selected alias")
    return by_target


def propose(p,v,item,helpers,locations,slots,drop,alias):
    obj,t,body,refs = item
    controls,links,old = [],[],[]
    for ref in refs:
        j,k,a,s = ref
        roles = [r for r,h in helpers.items() if j in h["fields"]]
        if not roles:
            link = V["link"](p,obj,ref,locations,None,{})
            links.append(link)
            old.append(link)
            continue
        name, = roles
        h = helpers[name]
        if name=="drop_in_place":
            stack = Y["read_stack"](p,body,j)
            dst = drop[int(not stack)]
            options = set(slots["alternates"])
        elif name=="reserve_rehash":
            dst = alias
            options = {u for u,x in p.got.items() if x in h["hits"]}
        elif name=="grow_one":
            dst = slots["pair"]-8
            options = {u for u,x in p.got.items() if x in h["hits"]}
        else:
            dst = slots[name]
            options = set(h["hits"])
        require(dst in options,"eligible destination")
        links.append(F["field"](ref,name,dst,h["sha256"]))
        old.append(F["field"](ref,name,slots["pair"] if name=="reserve_rehash" else dst,h["sha256"]))
        for alt in sorted(options-{dst}):
            encoded = struct.pack("<i",alt+a-v-j)
            controls.append(dict(offset=j,other=alt,encoded=encoded.hex(),rejected=read(p.text,v+j,4)!=encoded))
    return links,old,controls


def full_helpers(index,drops):
    helpers = {}
    for name,h in index.items():
        short = name.lstrip("0123456789")
        helpers[short] = dict(fields=[h["offset"]],sha256=h["source_sha256"],hits=h["candidates"])
    helpers["drop_in_place"] = dict(fields=[x["offset"] for x in drops],sha256=drops[0]["sha256"])
    require(len({x["sha256"] for x in drops})==1,"same synthetic cleanup")
    return helpers


def compare(args):
    p = S["Placement"](args.deps)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    unique,unique_ids = sources(p,args)
    unique_rows = dict(p.rows)
    compiled,ids,index,sets,tables,drops = Y["sources"](p,args)
    major,first,remote,plans,proof = Y["reference"](p,index,sets)
    spans,landmarks = Y["landmarks"](p,major,sets)
    pairs,alignment = Y["landmarks_for_payload"](p,major,remote,sets,proof,spans)
    consumers = Y["consumers"](p,plans,first)
    g, = set(major)-{first,remote}
    observed = classes(p,sets,g)
    require(len(sets[g])==22,"all disjoint surrounding calls")
    by_stride = {r[0]["stride"]:v for v,r in consumers.items()}
    require(set(by_stride)=={56,64},"both full vector callers")
    aliases = {proof[n]["slot"] for n in by_stride}
    destination, = {p.got[x] for x in aliases}
    require(aliases=={s for s,t in p.got.items() if t==destination} and destination not in observed,
            "separate complete alias class")
    alternates = sorted({u for details in alignment["groups"] for role in by_stride for u in details["candidates"][role]})
    def full(v,n,alias):
        a = plans[v]
        require(a["group"]==g,"same reserve group")
        key = a["key"]
        helpers = full_helpers(index[key],drops[key])
        slots = dict(try_reserve_exact=g[0],reserve_exact=g[1],pair=proof[n]["slot"],alternates=alternates)
        return propose(p,v,compiled[key],helpers,tables[a["cluster"]],slots,pairs[g][n],alias)
    # Fix the earlier, independently reconstructed 64-stride full caller.
    # The 56-stride full caller stays absent from all input references.
    witness = by_stride[64]
    alias = proof[64]["slot"]
    anchors,_,anchor_tests = full(witness,64,alias)
    score = Z["X"]["score"]
    checked = score(p,compiled,{witness:(anchors,[])},[],{})
    require(not checked["partial-code.bin"] and all(t["rejected"] for t in anchor_tests),
            "unmasked separate alias witness")
    witness_row, = json.loads(checked["linked-comparison.json"])["records"]
    # Only an input witness. Do not add this row to the measured archive.
    witness_row["va"] = witness
    witness_row["alternate_tests"] = anchor_tests
    retry = by_stride[56]
    p.rows = {retry:p.rows[retry],**unique_rows}
    compiled.update(unique)
    owners = strides(p,unique_rows)
    predicted,previous,controls,neighbors = {},{},{},{}
    for v,row in sorted(p.rows.items()):
        if v==retry:
            new,old,tests = full(v,56,alias)
        else:
            item = compiled[row["source"]["body_sha256"]]
            obj,t,body,refs = item
            h = W["roles"](p,obj,refs)
            keys = {V["key_for"](p,obj,s) for j,k,a,s in refs if k==2}
            table,finish,sides = P["neighborhood"](p,v,h["finish_grow"]["hits"],keys)
            n = owners[v]["stride"]
            neighbors[v] = dict(helpers=h,brackets=sides)
            slots = dict(finish_grow=finish,pair=proof[n]["slot"],alternates=alternates)
            new,old,tests = propose(p,v,item,h,table,slots,pairs[g][n],alias)
        predicted[v] = new,[]
        previous[v] = old,[]
        controls[v] = tests
    inputs = dict(templates=ids,unique_templates=unique_ids,lock=V["LOCK"],census=R["CENSUS"],
                  baseline_sha256=Z["REGISTRY"],consumers=consumers,plans=plans,helpers=index,
                  observations=proof,landmarks=landmarks,alignment=alignment,nearby=observed,
                  outside=witness_row,neighbors=neighbors,owners=owners,controls=controls)
    result = score(p,compiled,predicted,[],inputs)
    for name,data in score(p,compiled,previous,[],{}).items():
        result["paired-"+name] = data
    require(not result["partial-code.bin"] and
            all(t["rejected"] for tests in controls.values() for t in tests),"alias controls")
    failed = json.loads(result["paired-partial-comparison.json"])["rejected"]
    require(len(failed)==2 and {f["offset"] for f in failed}=={217,874} and
            all(f["role"]=="reserve_rehash" and f["destination"]==proof[56]["slot"] for f in failed),
            "preserved paired rehash failure")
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
