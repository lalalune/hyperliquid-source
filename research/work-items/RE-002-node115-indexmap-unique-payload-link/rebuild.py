"""Resolve unique insertions by outside payload construction and cleanup paths."""
from bisect import bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
Y = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-insert-twins-link/rebuild.py"))
W = Y["I"]["U"]
V = W["V"]
instructions,cleanup = Y["instructions"],Y["cleanup"]
A,R,F,Z,S,T,digest,fields,require,read = (V[k] for k in ("A","R","F","Z","S","T","digest","fields","require","read"))
RAW = R["RAW"]


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return w["crate"]=="indexmap" and "insert_unique" in w["source_symbol"] and w["bytes"] in (1141,1009)
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==2 and len(p.rows)==4,"four unique insertions")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(p.rows.keys()<=p.excluded,"observations exclude all measured callers")
    return compiled,ids


def callers(p,targets):
    # Discard the complete insertion/removal corpus before looking up
    # references. Require a decoded direct call inside another FDE.
    _,calls,_ = S["external_refs"](p.text,{v:dict(end=p.frames[v]) for v in p.excluded},set(targets))
    result = defaultdict(list)
    for t in targets:
        for q in sorted(calls[t]):
            v = p.frames_sorted[bisect_right(p.frames_sorted,q)-1]
            if v in p.excluded or q+5>p.frames[v]:
                continue
            direct,_,_,info = p.inspect(v)
            if (q-v,t) in direct:
                result[t].append(dict(info,offset=q-v))
    return result


def contiguous(ops,text):
    names = [i.mnemonic+" "+i.op_str for i in ops]
    return any(names[j:j+len(text)]==text for j in range(len(names)-len(text)+1))


def identify(p,targets):
    # One independent user per 112-byte bucket. Its return-value consumers
    # distinguish the overflow-sentinel variant from the embedded hash table.
    incoming = callers(p,targets)
    wrappers = [c["va"] for v,sites in incoming.items() for c in sites if c["length"]==166]
    parents = callers(p,wrappers)
    proof = {}
    for v in targets:
        site, = incoming[v]
        u = site["va"]
        data,ops = instructions(p,u)
        if u in wrappers:
            require(contiguous(ops,["mov qword ptr [rsp + 8], 0","mov qword ptr [rsp + 0x10], 8",
                "xorps xmm0, xmm0","movups xmmword ptr [rsp + 0x18], xmm0","mov qword ptr [rsp + 0x28], 0",
                "mov qword ptr [rsp + 0x30], 8","movups xmmword ptr [rsp + 0x38], xmm0",
                "movups xmmword ptr [rsp + 0x48], xmm0"]),"two inline buffers")
            require(contiguous(ops,["imul rax, rdi, 0x70","add rax, qword ptr [rcx + 8]"]),"bucket index")
            hits = []
            for parent in parents[u]:
                caller = parent["va"]
                start = caller+parent["offset"]
                # RAX, as returned by this wrapper, must become argument RSI
                # for the following call without passing through another call.
                window = list(p.md.disasm(read(p.text,start,min(48,p.frames[caller]-start)),start))
                end = next((j for j,i in enumerate(window) if j and i.mnemonic=="call"),None)
                if end is None or window[end].operands[0].type!=x86.X86_OP_IMM:
                    continue
                t = window[end].operands[0].imm
                if t not in p.frames or t in p.excluded:
                    continue
                body = window[1:end]
                if not contiguous(body,["mov rsi, rax"]) or any(i.mnemonic not in ("lea","mov","xor")
                        or i.op_str.startswith(("rax,","eax,")) for i in body):
                    continue
                raw,nested = instructions(p,t)
                if contiguous(nested,["mov rbp, qword ptr [rsi]","mov rax, qword ptr [rsi + 0x18]",
                        "mov rcx, rbp","neg rcx","seto cl","cmp rax, 0x20"]):
                    hits.append(dict(parent=parent,reference=window[end].address-caller,
                                     path=[op.mnemonic+" "+op.op_str for op in window[:end+1]],
                                     consumer=t,length=len(raw),sha256=digest(raw)))
            require(hits,"separate overflow-sentinel witnesses")
            proof[v] = dict(shape="sentinel",site=site,hits=hits)
        else:
            require(contiguous(ops,["mov qword ptr [rsp + 0x98], 0","mov qword ptr [rsp + 0xa0], 8",
                    "mov qword ptr [rsp + 0xa8], 0"]) and
                    contiguous(ops,["movups xmm0, xmmword ptr fs:[rbp]","inc qword ptr fs:[rbp]",
                    "movups xmmword ptr [rsp + 0xd0], xmm0"]),"initialization with thread-local state")
            require(contiguous(ops,["lea rax, [rsi*8 + 0x17]",
                    "and rax, 0xfffffffffffffff0","add rsi, rax","add rsi, 0x11"]),
                    "hash table control and allocation arithmetic")
            proof[v] = dict(shape="table",site=site)
    require(len(wrappers)==2 and len(proof)==3,"three independent consumers")
    return proof


def neighborhood(p,v,finish,keys):
    candidates,inside = {},{}
    for u in p.frames_sorted:
        if u in p.excluded or abs(u-v)>16384 or not 900<=p.frames[u]-u<=1500:
            continue
        direct,indirect,locations,info = p.inspect(u)
        if not keys<=locations.keys():
            continue
        slots = [s for j,s in indirect if p.got.get(s) in p.frames]
        if not any(p.frames[p.got[s]]-p.got[s] in (1953,1969,1954) and s-8 in slots
                   and p.frames[p.got[s-8]]-p.got[s-8]==100 for s in slots):
            continue
        calls = [(j,d) for j,d in direct if d in finish]
        candidates[u] = locations,dict(info,finish=calls)
        if len(calls)==2 and calls[0][1]==calls[1][1]:
            inside[u] = calls[0][1]
    before = max(u for u in candidates if u<v)
    after = min(u for u in candidates if u>v)
    nearest = sorted(inside,key=lambda u:abs(v-u))[:2]
    require(len(nearest)==2 and len({inside[u] for u in nearest})==1,"two independent finish calls")
    references = sorted(set(nearest+[before,after]))
    table = {}
    for key in keys:
        table[key], = {candidates[u][0][key] for u in references}
    return table,inside[nearest[0]],[candidates[u][1] for u in references]


def profile(p,helpers,keys,table):
    available = {s for s,t in p.got.items() if t in helpers["reserve_rehash"]["hits"]}
    grows = {s for s,t in p.got.items() if t in helpers["grow_one"]["hits"]}
    witnesses = defaultdict(list)
    for slot in sorted(available):
        for u in sorted(p.indirect[slot]):
            direct,indirect,locations,info = p.inspect(u)
            slots = [(j,s) for j,s in indirect if s in grows or s==slot]
            if len(slots)!=2 or not keys<=locations.keys() or {s for j,s in slots}!={slot-8,slot}:
                continue
            local, = {locations[k]==table[k] for k in keys}
            tails = [(j,d) for j,d in direct if j>=info["length"]-80]
            witnesses[slot].append(dict(info,pair=slots,local=local,tails=tails))
    require(available==witnesses.keys(),"paired witnesses for every candidate")
    return witnesses,grows


def variant(p,t):
    data,ops = instructions(p,t)
    if contiguous(ops,["mov rsi, qword ptr [rdi]","mov rax, rsi","neg rax"]):
        require(any(i.mnemonic=="jno" for i in ops) and
                contiguous(ops,["mov rdx, qword ptr [rbx + 0x10]","mov rax, qword ptr [rbx + 0x18]"]),
                "same overflow sentinel and header")
        return "sentinel"
    require(contiguous(ops,["lea rcx, [rsi*8 + 0x17]","and rcx, 0xfffffffffffffff0",
            "add rsi, rcx","add rsi, 0x11"]) and contiguous(ops,["mov rsi, qword ptr [rdi + 0x20]"]),
            "same table cleanup")
    return "table"


def predict(p,v,item,shapes):
    obj,t,body,refs = item
    helpers = W["roles"](p,obj,refs)
    keys = {V["key_for"](p,obj,s) for j,k,a,s in refs if k==2}
    require(len(keys)==6,"six panic sites")
    table,finish,sides = neighborhood(p,v,helpers["finish_grow"]["hits"],keys)
    options,grows = profile(p,helpers,keys,table)
    matches = {}
    if v not in shapes:
        require("drop_in_place" not in helpers,"no cleanup in source")
        slot, = [s for s,hits in options.items() if all(not w["tails"] for w in hits)]
        require(len(options)==3 and len(options[slot])>=3 and
                all(len(w["tails"])==2 for s,hits in options.items() if s!=slot for w in hits),
                "other two layouts require drops")
    else:
        for s,hits in options.items():
            require(len(hits)>=3 and all(len(w["tails"])>=2 for w in hits),"cleanup transfers")
            local, = [w for w in hits if w["local"]]
            dst, = {x for j,x in local["tails"]}
            matches[s] = dict(drop=cleanup(p,dst),shape=variant(p,dst))
        require(len(matches)==2,"two payload shapes")
        slot, = [s for s,x in matches.items() if x["shape"]==shapes[v]["shape"]]
    targets = dict(reserve_rehash=slot,grow_one=slot-8,finish_grow=finish)
    if matches:
        targets["drop_in_place"] = matches[slot]["drop"]["va"]
        require(helpers["drop_in_place"]["sha256"]!=matches[slot]["drop"]["sha256"],"synthetic cleanup differs")
    links,controls = [],[]
    for ref in refs:
        j,k,a,s = ref
        role = [r for r,h in helpers.items() if j in h["fields"]]
        if not role:
            links.append(V["link"](p,obj,ref,table,None,{}))
            continue
        name, = role
        dst = targets[name]
        links.append(F["field"](ref,name,dst,helpers[name]["sha256"]))
        if name=="reserve_rehash":
            others = set(options)
        elif name=="grow_one":
            others = grows
        elif name=="drop_in_place":
            others = {t for group in options.values() for w in group for j,t in w["tails"]}
        else:
            others = set(helpers[name]["hits"])
        for alt in sorted(others-{dst}):
            encoded = struct.pack("<i",alt+a-v-j)
            controls.append(dict(offset=j,other=alt,encoded=encoded.hex(),rejected=read(p.text,v+j,4)!=encoded))
    return links,dict(helpers=helpers,brackets=sides,paired=options,variants=matches),controls


def compare(args):
    p = S["Placement"](args.deps)
    compiled,ids = sources(p,args)
    p.md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.md.detail = True
    W["outside"](p)
    shapes = identify(p,[v for v in p.rows if p.frames[v]-v==1141])
    predicted,proof,controls = {},{},{}
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        links,proof[v],controls[v] = predict(p,v,compiled[key],shapes)
        predicted[v] = links,[]
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  controls=controls,anchors=proof,consumers=shapes)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(not result["partial-code.bin"],"all complete")
    require(all(t["rejected"] for group in controls.values() for t in group),"alternate placements")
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
