"""Place IndexMap unique insertion from paired RawTable and RawVec calls."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone
import capstone.x86 as x86

PACKET = Path(__file__).resolve().parent
V = runpy.run_path(str(PACKET.parent/"RE-002-node115-indexmap-version-link/rebuild.py"))
A,R,F,Z,S,T,digest,fields,require,read = (V[k] for k in ("A","R","F","Z","S","T","digest","fields","require","read"))
RAW = R["RAW"]


def sources(p,args):
    require(digest((args.new/"Cargo.lock").read_bytes())==V["LOCK"],"indexmap 2.10 lock")
    def select(w):
        return w["crate"]=="indexmap" and "insert_unique" in w["source_symbol"] and w["bytes"] in (939,1165,1157,987)
    compiled,ids = R["sources"](p,args,select)
    require(len(compiled)==len(p.rows)==4,"four distinct insertions")
    p.excluded = {w["start"] for w in json.loads((args.vd/"windows.json").read_bytes())["records"]
                  if w["crate"]=="indexmap" and any(s in w["source_symbol"] for s in
                  ("swap_remove","insert_unique","11insert_full17h"))}
    require(p.rows.keys()<=p.excluded,"observations exclude all measured callers")
    return compiled,ids


def outside(p):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    md.detail = True
    @lru_cache(None)
    def inspect(v):
        require(v not in p.excluded and all(v>=p.frames[t] or p.frames[v]<=t for t in p.rows),"disjoint FDE")
        data = read(p.text,v,p.frames[v]-v)
        direct,indirect,locations = [],[],{}
        for ins in md.disasm(data,v):
            j = ins.address-v
            if ins.mnemonic=="lea" and ins.operands[1].mem.base==x86.X86_REG_RIP:
                dst = ins.address+ins.size+ins.operands[1].mem.disp
                key = R["descriptor"](p,dst)
                if key and key[0]==RAW:
                    require(locations.setdefault(key,dst)==dst,"consistent reference")
            elif ins.mnemonic=="call":
                op = ins.operands[0]
                if op.type==x86.X86_OP_IMM and ins.size==5 and op.imm in p.frames:
                    direct.append((j,op.imm))
                elif op.type==x86.X86_OP_MEM and ins.size==6 and op.mem.base==x86.X86_REG_RIP:
                    indirect.append((j,ins.address+ins.size+op.mem.disp))
        return direct,indirect,locations,dict(va=v,length=len(data),sha256=digest(data))
    p.inspect = inspect
    p.frames_sorted = sorted(p.frames)
    p.indirect = defaultdict(set)
    # Only keep candidate FDEs. Decode instruction boundaries before using any site.
    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v in p.excluded:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    i = -1
    while (i:=code.find(b"\xff\x15",i+1))>=0 and i+6<=len(code):
        slot = base+i+6+struct.unpack_from("<i",code,i+2)[0]
        dst = p.got.get(slot)
        if dst in p.frames and p.frames[dst]-dst in (1953,1969):
            v = p.frames_sorted[bisect_right(p.frames_sorted,base+i)-1]
            if v not in p.excluded and base+i+6<=p.frames[v]:
                p.indirect[slot].add(v)


def roles(p,obj,refs):
    helpers = {}
    for j,k,a,s in refs:
        if k==2 or s.name in p.imports:
            continue
        x,y = p.resolve(obj,s)
        sec = x.get_section(y["st_shndx"])
        if "panicking" in sec.name:
            continue
        role, = [r for r in ("reserve_rehash","grow_one","finish_grow","drop_in_place") if r in sec.name]
        out = helpers.setdefault(role,dict(fields=[],sha256=digest(sec.data()),length=len(sec.data()),
                                           symbol=T["report_name"](sec.name)))
        require(digest(sec.data())==out["sha256"],"same source helper")
        out["fields"].append(j)
        if role!="drop_in_place":
            out["hits"] = sorted(p.function(obj,s)[2])
    return helpers


def bracket(p,v,finish,keys):
    candidates = {}
    for u in p.frames_sorted:
        if u in p.excluded or abs(u-v)>16384 or not 900<=p.frames[u]-u<=1200:
            continue
        direct,indirect,locations,info = p.inspect(u)
        calls = [(j,d) for j,d in direct if d in finish]
        if len(calls)!=2 or calls[0][1]!=calls[1][1] or not keys<=locations.keys():
            continue
        slots = [s for j,s in indirect if p.got.get(s) in p.frames]
        if not any(p.frames[p.got[s]]-p.got[s] in (1953,1969,1954) and s-8 in slots
                   and p.frames[p.got[s-8]]-p.got[s-8]==100 for s in slots):
            continue
        candidates[u] = locations,dict(info,finish=calls)
    before = max(u for u in candidates if u<v)
    after = min(u for u in candidates if u>v)
    left,a = candidates[before]
    right,b = candidates[after]
    require(all(left[k]==right[k] for k in keys) and a["finish"][0][1]==b["finish"][0][1],"bracket agreement")
    return {k:left[k] for k in keys},a["finish"][0][1],[a,b]


def predict(p,v,item):
    obj,t,body,refs = item
    helpers = roles(p,obj,refs)
    keys = {V["key_for"](p,obj,s) for j,k,a,s in refs if k==2}
    require(len(keys)==6,"six panic sites")
    table,finish,sides = bracket(p,v,helpers["finish_grow"]["hits"],keys)
    rehash, = helpers["reserve_rehash"]["hits"]
    slot = p.slot_for(rehash)
    growth = {s for s,d in p.got.items() if d in helpers["grow_one"]["hits"]}
    witnesses = []
    for u in sorted(p.indirect[slot]):
        direct,indirect,locations,info = p.inspect(u)
        slots = [(j,s) for j,s in indirect if s in growth or s==slot]
        if len(slots)!=2 or slots[1][1]!=slot or slots[0][1] not in growth or not keys<=locations.keys():
            continue
        tails = [(j,d) for j,d in direct if j>=info["length"]-80]
        related, = {locations[k]==table[k] for k in keys}
        witnesses.append(dict(info,pair=slots,local=related,tails=tails))
    require(len(witnesses)>=2,"independent paired transfers")
    grow, = {w["pair"][0][1] for w in witnesses}
    require(grow+8==slot,"paired adjacent dynamic slots")
    targets = dict(reserve_rehash=slot,grow_one=grow,finish_grow=finish)
    if "drop_in_place" in helpers:
        require(all(len(w["tails"])==3 for w in witnesses),"three cleanup transfers each")
        require(sum(len({d for j,d in w["tails"]})==1 for w in witnesses)>=2,"at least two agreeing triples")
        local, = [w for w in witnesses if w["local"]]
        drop, = {d for j,d in local["tails"]}
        targets["drop_in_place"] = drop
        data = read(p.text,drop,p.frames[drop]-drop)
        h = helpers["drop_in_place"]
        require(h["sha256"]!=digest(data) and h["length"]!=len(data),"different synthetic payload")
        h.update(target_length=len(data),target_sha256=digest(data))
    out = []
    tests = []
    for ref in refs:
        j,k,a,s = ref
        roles_at = [r for r,h in helpers.items() if j in h["fields"]]
        if not roles_at:
            out.append(V["link"](p,obj,ref,table,None,{}))
            continue
        role, = roles_at
        dst = targets[role]
        require(k==(9 if role in ("reserve_rehash","grow_one") else 4),"helper role and kind")
        out.append(F["field"](ref,role,dst,helpers[role]["sha256"]))
        if role=="drop_in_place":
            others = {d for w in witnesses for _,d in w["tails"]}
        elif role=="grow_one":
            others = growth
        else:
            others = {dst} if role=="reserve_rehash" else set(helpers[role]["hits"])
        tests.extend((j,a,d) for d in sorted(others-{dst}))
    return out,dict(helpers=helpers,brackets=sides,paired=witnesses),tests


def compare(args):
    p = S["Placement"](args.deps)
    compiled,ids = sources(p,args)
    outside(p)
    predicted,proof,controls = {},{},[]
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        out,proof[v],tests = predict(p,v,compiled[key])
        predicted[v] = out,[]
        for j,a,d in tests:
            alt = struct.pack("<i",d+a-v-j)
            controls.append(dict(va=v,offset=j,other=d,encoded=alt.hex(),rejected=read(p.text,v+j,4)!=alt))
    require(all(t["rejected"] for t in controls),"alternate placements")
    inputs = dict(templates=ids,lock=V["LOCK"],census=R["CENSUS"],baseline_sha256=Z["REGISTRY"],
                  controls=controls,anchors=proof)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(not result["partial-code.bin"],"all complete")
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
