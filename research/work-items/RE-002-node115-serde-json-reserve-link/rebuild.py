"""Resolve the remaining reader and formatter reserve calls via one source archive."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
Z = runpy.run_path(str(PACKET.parent/"RE-002-node115-serde-json-reader-link/rebuild.py"))
X,H,S,T,Y,digest,fields,require,read = (Z[k] for k in ("X","H","S","T","Y","digest","fields","require","read"))
RESERVE = "7reserve21do_reserve_and_handle17h"
PRIOR = {"reader":"9d22c7d54e7069ea283021854381df2452907e13fe0a94650f1b758729efc65c",
         "seq":"9b03987e4ae171067122714978f8503c2ef028c2b2c4eb52b809715e41fa8cfd"}


def symbol_set(p,pattern):
    return [(o,t) for name,(o,t) in p.symbols.items()
            if pattern in name and o.filename.startswith("serde_json-") and t["st_info"]["type"]=="STT_FUNC"]


def outside(p,reg):
    # One independently located raw-value deserializer refers to both the
    # specific ignore_str reader and the same named reserve symbol.
    (obj,t), = symbol_set(p,"21deserialize_raw_value17h")
    raw = obj.get_section(t["st_shndx"]).data()
    start, = p.function(obj,t)[2]
    row = reg[start]
    code = read(p.text,start,len(raw))
    require(start not in p.rows and len(raw)==t["st_size"]==p.frames[start]-start and
            digest(raw)==row["source"]["body_sha256"] and digest(code)==row["target_body_sha256"],
            "unique raw-value deserializer")
    targets = defaultdict(list)
    for j,k,a,s in fields(obj,t):
        if "10ignore_str17h" not in s.name and RESERVE not in s.name:
            continue
        require(raw[j:j+4]==bytes(4) and a==-4,"outside edge")
        dst = start+j-a+struct.unpack_from("<i",code,j)[0]
        if RESERVE in s.name:
            require(k==4 and code[j-1]==0xe8,"outside reserve call")
            symbol = s.name
            targets["reserve"].append((j,dst))
        else:
            require(k==9 and code[j-2:j]==b"\xff\x15","outside reader call")
            o,r = p.resolve(obj,s)
            reader, = p.function(o,r)[2]
            require(reader in p.rows and p.slot_for(reader)==dst and p.got[dst]==reader and
                    digest(o.get_section(r["st_shndx"]).data())==reg[reader]["source"]["body_sha256"],
                    "unique ignore_str")
            targets["ignore"].append((j,dst))
    require(len(targets["ignore"])==2 and len(set(d for j,d in targets["ignore"]))==1,"reader binding")
    (offset,helper), = targets["reserve"]
    (owner,sym), = symbol_set(p,RESERVE)
    require(sym.name==symbol and sym["st_info"]["bind"]=="STB_GLOBAL","one reserve definition")
    possible = p.function(owner,sym)[2]
    record = reg[helper]
    require(helper in possible and len(possible)>1 and helper not in p.rows,"shared reserve callee")
    body = read(p.text,helper,p.frames[helper]-helper)
    require(digest(body)==record["source"]["body_sha256"]==record["target_body_sha256"] and
            len(body)==sym["st_size"] and "do_reserve_and_handle" in record["label"],
            "already exact reserve body")
    return dict(anchor=start,id=row["id"],symbol=t.name,unlinked_sha256=digest(raw),target_sha256=digest(code),
                offset=offset,ignore_reader=reader,ignore_slots=targets["ignore"],helper=helper,
                helper_id=record["id"],helper_symbol=symbol,helper_sha256=digest(body),candidates=possible)


def emitters(p,reg,proof):
    # Use both copies of Write::write_char from the same archive. Require
    # the complete source pair in section order with no intervening FDE.
    chars = symbol_set(p,"3fmt5Write10write_char")
    strings = symbol_set(p,"3fmt5Write9write_str")
    require(len(chars)==len(strings)==2,"two codegen-unit copies")
    pairs = []
    for o,t in chars:
        (owner,other), = [(x,y) for x,y in strings if x==o]
        require(other["st_shndx"]==t["st_shndx"]+2,"adjacent sections and relocation table")
        first = o.get_section(t["st_shndx"])
        second = o.get_section(other["st_shndx"])
        require(first["sh_addralign"]==second["sh_addralign"]==16,"source alignment")
        (j,k,a,s), = fields(o,t)
        require(k==4 and a==-4 and s.name==proof["helper_symbol"],"write_char shared reserve")
        pairs.append((o,t,other,first.data(),second.data(),j))
    require(len({(a,b,j) for o,t,other,a,b,j in pairs})==1,"identical section pairs")
    o,t,other,first,second,j = pairs[0]
    labels = p.function(o,t)[2]
    followers = p.function(o,other)[2]
    starts = [x for x in labels if proof["anchor"]<x<proof["ignore_reader"]]
    require(len(starts)==len(pairs),"formatter copies inside the anchor interval")
    outside_callers = []
    source = (o,other,second,fields(o,other))
    ordered = {v:k for k,v in enumerate(sorted(p.frames))}
    for start in starts:
        candidate = bytearray(first)
        struct.pack_into("<i",candidate,j,proof["helper"]-4-j-start)
        require(candidate==read(p.text,start,len(first)) and start not in p.rows,
                "outside write_char agreement")
        v = (start+len(first)+15)&~15
        row = reg[v]
        require(v in followers and ordered[v]==ordered[start]+1 and
                len(second)==p.frames[v]-v==row["end"]-v and digest(second)==row["source"]["body_sha256"] and
                row["id"].startswith("node115-ser-w14-"),"formatter pair registration")
        p.rows[v] = dict(row,alternate_id=row["id"])
        outside_callers.append(dict(address=start,length=len(first),offset=j,unlinked_sha256=digest(first),
                                    linked_sha256=digest(candidate),follower=v))
    return source,outside_callers


def comparison_inputs(p,compiled,proof):
    p.locations = X["locations"](p)
    p.ordered = sorted(p.frames)
    p.got_options = {}
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.decoder.detail = True
    p.checked = {}
    p.memchr = Z["memchr_slot"](p)
    evidence = Y["error_anchors"](p)
    run = Z["location_run"](p,compiled)
    requests,roles = {},{}
    for v,row in sorted(p.rows.items()):
        obj,t,raw,refs = compiled[row["source"]["body_sha256"]]
        if not any(s.name==proof["helper_symbol"] for j,k,a,s in refs):
            continue
        edges = []
        for j,k,a,s in refs:
            if s.name==proof["helper_symbol"]:
                require(k==4 and raw[j-1]==0xe8 and s["st_info"]["bind"]=="STB_GLOBAL",
                        "same external symbol")
                edges.append((j,k,a,"reserve",s.name,[proof["helper"]]))
                continue
            role,name,opts = Z["identify"](p,obj,t,k,s)
            if role=="switch":
                require(v not in requests and all(0<=x<len(raw) for x in opts),"switch bounds")
                requests[v] = opts
            edges.append((j,k,a,role,name,opts))
        roles[v] = edges
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,{evidence["position"]})
    error = Z["errors"](p,evidence)
    tables = H["switches"](p,requests) if requests else {}
    return roles,tables,error,run

def propose(p,roles,tables,error,run,proof):
    predicted = {}
    count = 0
    for v,edges in roles.items():
        items = []
        for j,k,a,role,name,opts in edges:
            if role=="switch":
                addr = tables[v]
                raw = struct.pack("<84i",*(v+x-addr for x in opts))
                require(raw==p.ro[addr-p.base:addr-p.base+len(raw)],"full switch")
            elif role=="error":
                addr = error["wrappers"][p.errors[name]]["address"]
            elif name=="read.rs:570:9":
                addr = run[0]["address"]
                require(addr in opts,"source location run")
            else:
                addr, = opts
            field = dict(offset=j,kind=k,addend=a,role=role,name=name,destination=addr,basis="direct")
            if role=="reserve":
                field.update(support=proof["anchor"]+proof["offset"])
                count += 1
            items.append(field)
        predicted[v] = items,[]
    require(len(predicted)==6 and count==13,"reserve cohort")
    return predicted


def compare(args):
    p = S["Placement"](args.enc)
    compiled,_ = Z["sources"](p,args)
    reg = {w["start"]:w for w in json.loads(args.registry.read_bytes())["windows"]}
    proof = outside(p,reg)
    source,formatters = emitters(p,reg,proof)
    compiled[digest(source[2])] = source
    roles,tables,error,run = comparison_inputs(p,compiled,proof)
    predicted = propose(p,roles,tables,error,run,proof)
    # A separate full-sized helper with the same fixed code must fail.
    wrong = min((x for x in proof["candidates"] if x!=proof["helper"]),key=lambda x:abs(x-proof["helper"]))
    wrong_fields = []
    for v,(items,_) in predicted.items():
        row = p.rows[v]
        raw = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
        for f in items:
            if f["role"]!="reserve":
                continue
            j = f["offset"]
            disp = struct.pack("<i",wrong+f["addend"]-j-v)
            native = read(p.text,v+j,4)
            require(native!=disp,"wrong reserve alternative")
            wrong_fields.append(dict(id=row["id"],offset=j,alternative=wrong,predicted=disp.hex(),
                                     mismatches=sum(a!=b for a,b in zip(disp,native))))
    # The previous trial reports are used only after all new assignments.
    prior = {}
    for slug,sha in PRIOR.items():
        path = PACKET.parent/f"RE-002-node115-serde-json-{slug}-link/linked-comparison.json"
        blob = path.read_bytes()
        require(digest(blob)==sha,"prior report")
        prior.update({r["id"]:r for r in json.loads(blob)["records"]})
    earlier = {}
    for v in predicted:
        record = prior[p.rows[v]["id"]]
        require(record["direct_raw_equal_bytes"]<record["length"]==record["after_raw_equal_bytes"] and
                record["unlinked_sha256"]==p.rows[v]["source"]["body_sha256"] and
                all(RESERVE in f["name"] for f in record["fields"] if f["basis"]=="trial"),
                "caller was exact only with reserve trials")
        earlier[record["id"]] = record["direct_raw_equal_bytes"]
    inputs = dict(baseline_sha256=Z["REGISTRY"],lock=Z["LOCK"],aux_lock=Y["LOCK"],prior_reports=PRIOR,
                  reserve=proof,formatters=formatters,previous_direct_bytes=earlier,negative=wrong_fields,
                  locations=run,reader_errors=error,memchr2=p.memchr)
    result = X["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==6,"all reserve sites confirmed")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for label in ("registry","enc","deps"):
        parser.add_argument(label,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
