"""Place previously excluded Serde visitors using direct outside sibling calls."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
P = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-primitive-link/rebuild.py"))
I,G,S,T = (P[k] for k in ("I","G","S","T"))
digest,fields,read,require = (P[k] for k in ("digest","fields","read","require"))
LAYOUT = PACKET.parent/"RE-002-node115-serde-core-visitor-layouts-census/harness"
LOCK = "be2f640c6abc895bd0f040d8217ab8f976f280cc10180023f8582f573580f247"


def templates(p,args):
    require(digest((LAYOUT/"Cargo.lock").read_bytes())==LOCK,"layout harness lock")
    require(digest((PACKET.parent/"RE-002-node115-rmp-serde-any-num-census/harness/Cargo.lock").read_bytes())==
            "5ddb01ac2336a4098987f6b7f37bed9289ffb78a87bc5f58687a7d509b3372fd","numeric lock")
    for stem,sha in G["INPUTS"].items():
        path = PACKET.parent/("RE-002-node115-rmp-serde-"+stem+"-census/harness/Cargo.lock")
        require(digest(path.read_bytes())==sha,"numeric harness "+stem)
    files = [f for f in sorted(args.deps.glob("*.rcgu.o")) if
             f.name.split(".")[1].startswith(("hl_node115_rmp_","rmp_serde-","core-","alloc-","serde_core-"))
             and f.read_bytes()[:4]==b"\x7fELF"]
    extras = [f for f in sorted(args.layouts.glob("hl_node115_serde_vis_w2-*.hl_node115_serde_vis_w2.*.rcgu.o"))
              if f.read_bytes()[:4]==b"\x7fELF"]
    require(files and extras,"both object sets")
    objects,_ = T["objects"](files)
    objects.update(T["objects"](extras)[0])
    out = {}
    for name,(obj,sym) in sorted(objects.items()):
        match = I["METHOD"].search(name)
        if not match or "serde_core2de7Visitor" not in name or sym["st_info"]["type"]!="STT_FUNC":
            continue
        rels = fields(obj,sym)
        if [k for j,k,a,s in rels]!=[2,9,2,2,4]:
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        require(not sym["st_value"] and sym["st_size"]==len(raw) and all(
                a==-4 and raw[j:j+4]==bytes(4) for j,k,a,s in rels),"object section")
        key = digest(raw),match.group(1)
        out.setdefault(key,(raw,tuple((j,k,a) for j,k,a,s in rels),obj.filename,T["report_name"](name)))
    return out


def inputs(p,args,reg):
    previous = (P["PACKET"]/"visitor-inputs.json").read_bytes()
    require(digest(previous)=="0c891d5e6a290a3894690fa6dca335267c5e3c5cde565f3b6a93efbebea225c6",
            "prior outside list")
    # Use only the source identity, method name and extent. In particular,
    # observed_destinations from the numeric caller study are never loaded
    # into the plan, including for the reserved reference functions.
    builds = templates(p,args)
    selected,methods = {},{}
    starts = sorted(reg)
    for item in json.loads(previous)["anchors"]:
        v,n,name,sha = (item[k] for k in ("address","length","method","unlinked_sha256"))
        raw,refs,member,symbol = builds[sha,name]
        require(v+len(raw)==p.frames[v]==v+n and refs==tuple(map(tuple,item["relocations"])),"compiler extent and fields")
        if v in reg:
            row = reg[v]
            require(item["id"]==row["id"] and sha==row["source"]["body_sha256"]!=row["target_body_sha256"]
                    and row["end"]==v+n,"earlier differing source")
        else:
            i = bisect_right(starts,v)
            require(item["id"] is None and reg[starts[i-1]]["end"]<=v and v+n<=starts[i],
                    "new FDE overlaps a registered window")
        selected[v] = raw,refs,member,symbol
        methods[v] = name
    require(len(selected)==914 and len(selected.keys() & reg.keys())==889,"visitor cohort")
    return selected,methods


def compare(args):
    p = S["Placement"](args.deps)
    reg = P["registry"](args.registry)
    V = runpy.run_path(str(args.numbers/"rebuild.py"))["VISIT"]
    selected,names = inputs(p,args,reg)
    sources,methods,ctors = V["load_methods"](None)
    require(not names.keys() & methods.keys(),"disjoint visitor lists")
    methods.update(names)
    # Remove all measured methods before the prefilter for direct callers.
    code = bytearray(p.text.data())
    base = p.text["sh_addr"]
    for v in names:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    edges = V["direct_edges"](code,base,p.frames,methods)
    anchors,all_predictions = V["plan"](edges,methods)
    plans = {v:rec for v,rec in all_predictions.items() if v in selected}
    require(not plans.keys() & anchors,"no self-support")
    def native(v):
        return read(p.text,v,p.frames[v]-v)
    prior = V["PRIOR"]
    data = (S["ROOT"]/"artifacts/node/115/hl-node").read_bytes()
    require(digest(data)==S["TARGET"],"node #115")
    _,ro,_,rel_map,_,_ = prior["load_node115_elf"](data)
    slot,template = V["fixed_targets"](data,ro,rel_map,native)
    for dst,(body,refs) in ctors.items():
        require(V["compare"](body,native(dst),refs)["relocation_qualified"],"constructor")
    bindings = {}
    for anchor in sorted({a for _,a,_,_ in plans.values()}):
        require(anchor in anchors,"reserved method")
        source = selected[anchor][:2] if anchor in selected else sources[anchor]
        raw = native(anchor)
        values = [anchor+j-a+struct.unpack_from("<i",raw,j)[0] for j,k,a in source[1]]
        vt,got,display,msg,ctor = values
        require(p.slots.get(vt+24) in p.frames and got==slot and msg==template and ctor in ctors and
                native(display)==P["DISPLAY"] and V["place"](source,anchor,values)==raw,"reserved helper")
        bindings[anchor] = values
    outputs,records,bad = bytearray(),[],[]
    for v,(caller,anchor,sibling_site,site) in sorted(plans.items()):
        raw,refs,member,symbol = selected[v]
        values = bindings[anchor]
        placed = V["place"]((raw,refs),v,values)
        control = V["place"]((raw,refs),v,[x+8 for x in values])
        target = native(v)
        previous = reg.get(v)
        if previous:
            require(digest(target)==previous["target_body_sha256"],"prior digest")
        item = dict(id=previous["id"] if previous else f"node115-rmp-visitor-peer-{v:x}",
                    dependency=previous["dependency"] if previous else "vendored-crates",
                    group="prior" if previous else "additional",symbol=symbol,member=member,
                    unlinked_sha256=digest(raw),target_body_sha256=digest(target),length=len(raw),
                    caller=caller,anchor=anchor,anchor_site=sibling_site,site=site,
                    before_raw_equal_bytes=sum(x==y for x,y in zip(raw,target)),
                    after_raw_equal_bytes=sum(x==y for x,y in zip(placed,target)),
                    fields=[dict(offset=j,kind=k,addend=a,destination=address)
                            for (j,k,a),address in zip(refs,values,strict=True)])
        if placed!=target:
            bad.append(dict(**item,predicted=placed.hex(),
                            unequal_offsets=[i for i,b in enumerate(placed) if b!=target[i]]))
            continue
        require(all(control[j:j+4]!=target[j:j+4] for j,k,a in refs),"shifted fields")
        records.append(dict(**item,offset=len(outputs),linked_sha256=digest(placed),sha256=digest(placed),
                            control_mismatches=sum(x!=y for x,y in zip(control,target))))
        outputs.extend(placed)
    require(len(records)==635 and len(outputs)==71391 and len(bad)==1,"prediction partition")
    summary = dict(target_sha256=S["TARGET"],records=records,rejected=bad,
                   reserved=sorted(names.keys() & anchors),ungrouped=sorted(names.keys()-anchors-plans.keys()))
    return {"linked-code.bin":bytes(outputs),"linked-comparison.json":(json.dumps(summary,sort_keys=True,
                                                 separators=(",",":"))+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("deps","layouts","registry"):
        parser.add_argument(arg,type=Path)
    parser.add_argument("--numbers",type=Path,default=PACKET.parent/"RE-002-node115-rmp-number-link")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
