"""Place the hashbrown reserve and reference-counted cleanup families against node 115."""
import argparse
import json
from pathlib import Path
import runpy
import struct



PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-seed-link/rebuild.py"))
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-reserve-link/rebuild.py"))
F,Z,S,T,digest,fields,require,read,W4,W4_RECORDS,W4_CODE = (
    H[k] for k in ("F","Z","S","T","digest","fields","require","read","W4","W4_RECORDS","W4_CODE"))
A = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-alloy-link/rebuild.py"))
LOCK,MANIFEST = H["LOCK"],H["MANIFEST"]


def sources(p,args):
    lock = args.lock
    require(digest(lock.read_bytes())==LOCK and digest(lock.with_name("Cargo.toml").read_bytes())==MANIFEST,
            "W3 revm41 graph")
    raw = (W4/"bodies.bin").read_bytes()
    records = (W4/"census.json").read_bytes()
    prior = args.registry.read_bytes()
    require(digest(records)==W4_RECORDS and digest(raw)==W4_CODE and digest(prior)==Z["REGISTRY"],"census inputs")
    reg = {r["start"]:r for r in json.loads(prior)["windows"]}
    p.alloc_error, = [v for v,r in reg.items() if r["label"]=="alloc::alloc::handle_alloc_error"]
    row = reg[p.alloc_error]
    require(row["target_body_sha256"]==row["source"]["body_sha256"]==digest(read(p.text,p.alloc_error,19)) and
            p.frames[p.alloc_error]==p.alloc_error+19,"allocation wrapper")
    p.got_options = {}
    p.rows,wanted,originals = {},{},{}
    p.omit = {w["start"] for w in json.loads(records)["records"] if w["crate"]=="hashbrown"}
    for w in json.loads(records)["records"]:
        v = w["start"]
        size = w["end"]-v
        if w["crate"]!="hashbrown" or size not in (1848,263):
            continue
        r = reg[v]
        body = raw[w["source_offset"]:w["source_offset"]+size]
        key = digest(body)
        require(r["id"]==f"node115-w4-thinlto-vendored-crates-{v:x}" and r["end"]==p.frames[v]==w["end"] and
                key==w["source_body_sha256"]==r["source"]["body_sha256"]!=r["target_body_sha256"]==w["target_body_sha256"],
                "original registered section")
        layout = [(x["offset"],x["kind"],x["addend"]) for x in w["relocations"]]
        require(wanted.setdefault(key,layout)==layout and all(x["width"]==4 for x in w["relocations"]),"field layout")
        p.rows[v] = dict(r,alternate_id=r["id"])
        originals[r["id"]] = dict(versions=w["candidate_versions"],symbol=w["symbol"])
    names = ("alloy_consensus-","revm_database-","revm_bytecode-","nybbles-","foldhash-","core-","alloc-")
    paths = [f for f in sorted(args.deps.glob("thinlto_w3_revm41-*.rcgu.o")) if f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](paths)
    compiled = {}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC" or not obj.filename.split(".")[1].startswith(names):
            continue
        body = obj.get_section(t["st_shndx"]).data()
        key = digest(body)
        if key not in wanted:
            continue
        refs = fields(obj,t)
        require(t["st_size"]==len(body) and not t["st_value"] and
                [(j,k,a) for j,k,a,s in refs]==wanted[key] and all(body[j:j+4]==bytes(4) for j,k,a,s in refs),
                "compiler extent and raw fields")
        compiled.setdefault(key,(obj,t,body,refs))
    require(len(p.rows)==4 and set(compiled)==set(wanted) and len(wanted)==2,"two original templates")
    return compiled,originals


def destination(p,v,ref):
    j,k,a,s = ref
    require(v not in p.rows and v+j+4<=p.frames[v],"complete outside field")
    return v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0]


def arc_slot(p,compiled):
    obj,t,raw,refs = next(src for src in compiled.values() if len(src[2])==263)
    ref, = [f for f in refs if "9drop_slow" in f[-1].name]
    sym = ref[-1]
    aliases = []
    for name,(o,y) in sorted(p.symbols.items()):
        if "FnOnce9call_once" not in name or y["st_size"]!=21 or o.filename!=obj.filename:
            continue
        links = fields(o,y)
        if len(links)==1 and links[0][-1].name==sym.name:
            aliases.append((o,y,links[0]))
    (x,y,field), = aliases
    wrapper_name = y.name
    require(field[:3]==(16,9,-4),"same-unit wrapper names the same drop")
    wrapper = x.get_section(y["st_shndx"]).data()
    _,_,hits = p.function(x,y)
    witnesses = []
    for where in sorted(hits):
        slot = destination(p,where,field)
        candidate = bytearray(wrapper)
        struct.pack_into("<i",candidate,16,slot-where-20)
        require(read(p.text,where,21)==candidate,"outside wrapper")
        witnesses.append(dict(va=where,slot=slot,sha256=digest(candidate)))
    chosen, = {w["slot"] for w in witnesses}
    addr = p.got[chosen]
    require(len(hits)==3 and p.slot_for(addr)==chosen and addr not in p.rows,"distinct drop witnesses")
    x,y = p.resolve(obj,sym)
    source = x.get_section(y["st_shndx"]).data()
    try:
        _,_,matches = p.function(obj,sym)
    except ValueError:
        matches = []
    require(not matches and len(source)==256 and p.frames[addr]-addr==273,"different drop specialization")
    return dict(slot=chosen,callee=addr,source_length=len(source),target_length=p.frames[addr]-addr,
                source_sha256=digest(source),target_sha256=digest(read(p.text,addr,p.frames[addr]-addr)),
                wrapper=wrapper_name,drop=field[-1].name,wrapper_sha256=digest(wrapper),witnesses=witnesses)


def reserve(p,compiled,seed):
    o,t,b,refs = next(src for src in compiled.values() if len(src[2])==1848)
    buckets = {}
    for j,k,a,s in refs:
        if (k==4 and s.name!="_Unwind_Resume") or j==984:
            x,y,opts = p.function(o,s)
            buckets[y["st_size"]] = x,y,sorted(opts)
    require(set(buckets)=={21,81,106,182},"reserve helper families")
    x,y,options = buckets[106]
    first,last = fields(x,y)
    require(first[-1].name==seed["static"] and "nybbles" in last[-1].name,"hash uses foldhash and Nibbles")
    u,n,hashes = p.function(x,last[-1])
    long, = fields(u,n)
    _,z,(code,) = p.function(u,long[-1])
    require("hash_bytes_long" in z.name and code not in p.rows,"unique foldhash long helper")
    pointer = p.slot_for(code)
    aliases = []
    for v in options:
        inner = destination(p,v,last)
        ok = (destination(p,v,first)==seed["slot"] and inner in hashes and destination(p,inner,long)==pointer)
        aliases.append(dict(va=v,hash=inner,compatible=ok))
    indices = [buckets[n][1]["st_shndx"] for n in (21,182,81)]+[t["st_shndx"]]
    require(all(buckets[n][0] is o for n in (21,182,81)) and
            indices==[i for i in range(indices[0],indices[-1]+1) if o.get_section(i)["sh_flags"]&4] and
            all(o.get_section(i)["sh_addralign"]==16 for i in indices),"aligned consecutive source sections")
    pairs = []
    for v in buckets[21][2]:
        # The FnOnce closure, 182-byte cleanup and 81-byte cleanup occupy
        # three consecutive source sections after aligning each to 16.
        l = (v+21+15)&-16
        s = (l+182+15)&-16
        require(l in buckets[182][2] and s in buckets[81][2] and all(q not in p.rows for q in (v,l,s)),
                "contiguous cleanups")
        pairs.append((v,l,s))
    chosen = {}
    for v in sorted(p.rows):
        if p.frames[v]-v!=1848:
            continue
        (a,l,s), = [triple for triple in pairs if (triple[2]+81+15)&-16==v]
        nearest = min((w["va"] for w in aliases if w["compatible"]),key=lambda q:abs(q-v))
        chosen[v] = {21:a,182:l,81:s,106:nearest}
    require(len({row[106] for row in chosen.values()})==len(chosen)==len(pairs)==2 and
            sum(t["compatible"] for t in aliases)==5,"two disjoint reserve groups and hash families")
    return dict(slot=pointer,hashes=aliases,options={n:o[2] for n,o in buckets.items()},chosen=chosen)


def compare(args):
    p = S["Placement"](args.deps)
    compiled,originals = sources(p,args)
    A["imports"](p)
    slot,seed = H["seed"](p)
    panic = A["panic"](p,compiled)
    arc = arc_slot(p,compiled)
    groups = reserve(p,compiled,seed)
    controls,predicted = [],{}
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j,k,a,s = ref
            opts = []
            if s.name in p.imports:
                links.append(R["static_link"](p,obj,ref,{}))
                continue
            if len(body)==263:
                require(j==70 and s.name==arc["drop"],"named Arc drop")
                dst,role,why = arc["slot"],"outside drop",arc["callee"]
                opts = [p.imports["_rjem_sdallocx"]]
            elif k==4 or j==984:
                _,callee,hits = p.function(obj,s)
                n = callee["st_size"]
                require(sorted(hits)==groups["options"][n],"outside helper aliases")
                dst,role,why,opts = groups["chosen"][v][n],"helper",n,hits
            elif k==2:
                x,y = p.resolve(obj,s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    dst,role,why = panic["descriptor"],"location",panic["path"]
                else:
                    value,opts = p.literal(x,y)
                    if value==R["OVERFLOW"]:
                        dst,role,why = panic["literal"],"overflow",panic["descriptor"]
                    else:
                        require(value==b"\x80"*16,"group marker")
                        dst, = opts
                        role,why = "literal",value.hex()
            else:
                links.append(R["static_link"](p,obj,ref,{}))
                continue
            links.append(F["field"](ref,role,dst,why))
            controls.extend((v,links[-1],q) for q in opts if q!=dst)
        predicted[v] = links,[]
    negatives = []
    for v,row in p.rows.items():
        body = compiled[row["source"]["body_sha256"]][2]
        row["original_equal"] = sum(a==b for a,b in zip(body,read(p.text,v,len(body)),strict=True))
    for v,field,dst in controls:
        j = field["offset"]
        data = struct.pack("<i",dst+field["addend"]-v-j)
        negatives.append(dict(id=p.rows[v]["id"],offset=j,other=dst,encoded=data.hex(),
                              rejected=read(p.text,v+j,4)!=data))
    inputs = dict(baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,manifest=MANIFEST,
                  representatives=originals,seed=seed,panic=panic,arc=arc,groups=groups,controls=negatives)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(negatives)==92 and all(c["rejected"] for c in negatives) and
            len(json.loads(result["linked-comparison.json"])["records"])==4 and
            json.loads(result["partial-comparison.json"])["all_fields"]==dict(placed=40,relocations=40,unresolved=0),
            "complete reserve and drop cohort")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("lock",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
