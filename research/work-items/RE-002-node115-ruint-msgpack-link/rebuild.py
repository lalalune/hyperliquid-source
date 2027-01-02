"""Link six ruint MessagePack serializers from three bounded scratch builds."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
S = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-serde-link/rebuild.py"))
T = S["T"]
TARGET = S["TARGET"]
read,digest,require,fields = (S[n] for n in ("read","digest","require","fields"))
CASES = {
    "cs": ("thinlto_w3cs-60dd32a7534d535a",
           "a17e29c23e3c316cd1ab8f7e7208d0afd579453f835ba50558410788e61fc7fa",
           "e2e4ffcf39bb36eabe135d1d488743c806be51629b37059a4fc8bef370de517e"),
    "original": ("thinlto_w3cs-a405c1b357523236",
                 "16aa8ff7b6c675dfd1317a16ddeb596e1c07e75bccd815df2cfb6e36f8b3b168",
                 "39c04afd6205367559ac38d2aa0468e429faf0f742df69c663fc92c2d7060367"),
    "matrix": ("thinlto_w3_matrix-639f0149fbae11d3",
               "396eda1c55cc22c318d1dd49c44f41c465b66652d9e4761f3f69d2dbde582e5d",
               "023983402a5c6b40fa332b6dca50cf6d1e646873b23f748ff1257882998db53d")}
STR,BINLEN,BIN = "encode3str9write_str","encode3bin13write_bin_len","encode3bin9write_bin"
FIRST = (0x29fe6a0,0x29fe7f0,0x43c43a0)


def build(args):
    checks = {}
    for tag,(_,manifest,digest_lock) in CASES.items():
        lock = getattr(args,tag)
        require(digest(lock.read_bytes())==digest_lock and
                digest(lock.with_name("Cargo.toml").read_bytes())==manifest,"lock and manifest "+tag)
        checks[tag] = dict(manifest=manifest,lock=digest_lock)
    checks["serde_json"] = digest((PACKET/"serde_json-1.0.151.crate").read_bytes())
    checks["ruint"] = digest((T["D"]["PACKET"]/"ruint-1.20.0.crate").read_bytes())
    require(checks["serde_json"]=="c841b55ecdae098c80dcae9cf767f6f8a0c2cdb3416bbef72181df4d0fe73f14"
            and checks["ruint"]==T["D"]["CRATE"],"published archives")
    return checks


def load(p,folder,tag):
    prefix = CASES[tag][0]
    main = prefix.split("-")[0]
    files = [f for f in sorted(folder.glob(prefix+"*rcgu.o")) if f.name.split(".")[1].split("-")[0] in
             (main,"ruint","serde_core","serde","serde_json","core","alloc","rmp_serde","rmp","bincode")]
    require(files,"objects for "+tag)
    syms,secs = T["objects"](files)
    p.symbols.update(syms)
    for key,values in secs.items():
        p.sections[key].extend(values)


def groups():
    records = {}
    for n in (3,4):
        doc = json.loads((PACKET.parent/f"RE-002-node115-thinlto-wave{n}-census/census.json").read_bytes())
        for row in doc["records"]:
            if row.get("crate")=="ruint":
                va = row["start"]
                records[va] = dict(row,id=f"node115-w{n}-thinlto-vendored-crates-{va:x}")
    return {v:{k:r for k,r in records.items() if r["source_body_sha256"]==records[v]["source_body_sha256"]}
            for v in FIRST}


def family_map(p):
    families = defaultdict(set)
    source = {}
    for name,(obj,sym) in p.symbols.items():
        tag = next((key for key in (STR,BINLEN,BIN) if key in name),None)
        if tag is None or sym["st_info"]["type"]!="STT_FUNC":
            continue
        try:
            _,_,hits = p.function(obj,sym)
        except ValueError as e:
            if not str(e).startswith("no matching callee "):
                raise
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        families[tag].update(hits)
        source[digest(raw)] = dict(name=T["report_name"](name),member=obj.filename,length=len(raw),candidates=hits)
    return families,source


def peers(p):
    path = S["PACKET"]/"linked-comparison.json"
    require(digest(path.read_bytes())=="b04db99b7927cf9f5cb8c7458462bf7d8f410b8e18d0b0e0988d31f3db85a73e","writer evidence")
    doc = json.loads(path.read_bytes())
    small = sorted({field["destination"] for row in doc["records"] if row["length"]==258
                    for field in row["fields"] if field["name"]=="fmt::Write vtable"})
    require(len(small)==3 and all(v+24 in p.slots for v in small),"serializer vtable groups")
    return small


def compare(args):
    inputs = build(args)
    p = S["Placement"](args.deps)
    for name in CASES:
        load(p,args.deps,name)
    families,source = family_map(p)
    rows,functions,helpers = {},{},set().union(*families.values())
    for first,group in groups().items():
        obj,sym = p.sections[group[first]["source_body_sha256"]][0]
        _,_,hits = p.function(obj,sym)
        require(hits==sorted(group),"caller FDEs")
        for va,row in group.items():
            functions[va] = obj,sym
            rows[va] = row
        for _,k,_,s in fields(obj,sym):
            if k==4 and s.name not in p.imports:
                helpers.update(p.function(obj,s)[2])
    require(len(rows)==6,"six serializer FDEs")
    p.labels,p.calls,_ = S["external_refs"](p.text,rows,helpers)
    small = peers(p)

    # The 1.21.1 serializer's LowerHex instantiation misses. Use the
    # independently qualified 1.20.0 implementation for the same width.
    original,old = functions[0x29fe7f0]
    alternate,new = functions[0x43c43a0]
    older,modern = [fields(o,s)[0][3] for o,s in ((original,old),(alternate,new))]
    require("LowerHex" in older.name and "LowerHex" in modern.name,"hex formatters")
    old_obj,old_sym = p.resolve(original,older)
    old_len = old_sym["st_size"]
    old_body = old_obj.get_section(old_sym["st_shndx"]).data()
    try:
        p.function(original,older)
    except ValueError as e:
        require(str(e).startswith("no matching callee "),"old formatter lookup")
    else:
        raise ValueError("unexpected 1.21.1 formatter")
    _,hex_fn,hex_hits = p.function(alternate,modern)
    require(old_len==431 and hex_fn["st_size"]==428 and len(hex_hits)==8,"width-specific formatter")
    output,records = bytearray(),[]
    for va,row in sorted(rows.items()):
        obj,sym = functions[va]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(not sym["st_value"] and len(raw)==sym["st_size"] and
                va+len(raw)==p.frames[va]==row["end"],"extent")
        writers,_ = p.writer_table(obj,sym)
        adjacent = min(small,key=lambda v:abs(p.slots[v+24]-va))
        writer = min(writers,key=lambda v:abs(v-adjacent))
        sites,vt = {},{}
        for _,k,_,s in fields(obj,sym):
            if k!=2:
                continue
            owner,t = p.resolve(obj,s)
            sec = owner.get_section(t["st_shndx"])
            if sec.name.startswith(".data.rel.ro"):
                if sec["sh_size"]==24:
                    path,line,col = T["R"]["source_location"](owner,t)
                    require(path.endswith((b"/ruint-1.20.0/src/support/serde.rs",
                                           b"/ruint-1.21.1/src/support/serde.rs")) and (line,col)==(48,10),"serializer source")
                    suffix = b"/z_vendor/ruint/src/support/serde.rs"
                    require(p.ro.count(suffix+b"\0")==1,"vendor path")
                    end = p.ro.index(suffix+b"\0")+len(suffix)
                    start = p.ro.rindex(b"\0",0,end)+1
                    data = struct.pack("<QQII",0,end-start,line,col)
                    sites = sorted(k for k,v in p.slots.items() if v==p.base+start and
                                   p.relro["sh_addr"]<=k<=p.relro["sh_addr"]+p.relro["sh_size"]-24 and
                                   read(p.relro,k,24)==data)
                elif sec["sh_size"]==32:
                    vt,_ = p.vtables(owner,t)
        require(len(sites)==3 and vt,"error placements")
        location = min(sites,key=lambda v:abs(v-writer))
        linked,first,control = bytearray(raw),bytearray(raw),bytearray(raw)
        placements = []
        for off,k,a,s in fields(obj,sym):
            require(k in (2,4,9) and raw[off:off+4]==bytes(4),"source field")
            initial = support = None
            name = T["report_name"](s.name)
            if s.name in p.imports:
                addr = p.imports[s.name]
                opts = [addr]
            else:
                owner,t = p.resolve(obj,s)
                sec = owner.get_section(t["st_shndx"])
                if sec.name.startswith(".text"):
                    if "LowerHex" in s.name:
                        opts = hex_hits
                        addr = min(opts,key=lambda v:abs(v-va))
                        support = T["report_name"](hex_fn.name)
                    else:
                        _,fn,opts = p.function(owner,t)
                        name = T["report_name"](fn.name)
                        tag = next((q for q in families if q in name),None)
                        if k==9:
                            opts = [slot for slot,dst in p.got.items() if dst in opts]
                            addr, = opts
                        elif tag:
                            initial = opts[0] if len(opts)==1 else S["closest_reference"](p.calls,opts,va)[0]
                            opts = sorted(families[tag])
                            if tag==STR:
                                lengths = sorted({p.frames[v]-v for v in opts})
                                cut = max(zip(lengths,lengths[1:]),key=lambda pair:pair[1]-pair[0])[0]
                                opts = [v for v in opts if (p.frames[v]-v>cut)==(fn["st_size"]>cut)]
                            addr,support = S["closest_reference"](p.calls,opts,va)
                        elif len(opts)==1 or "15to_be_bytes_vec" in name:
                            addr = min(opts,key=lambda v:abs(va-v))
                        else:
                            addr,support = S["closest_reference"](p.calls,opts,va)
                elif sec.name.startswith(".data.rel.ro"):
                    if sec["sh_size"]==48:
                        name,addr,opts,support = "fmt::Write vtable",writer,writers,adjacent
                    elif sec["sh_size"]==24:
                        name,addr,opts = "support/serde.rs:48:10",location,sites
                    else:
                        name,addr,opts = "fmt::Error vtable",min(vt,key=lambda v:abs(v-location)),vt
                else:
                    value,opts = p.literal(owner,t)
                    name = "literal "+value.hex()
                    addr,support = S["closest_reference"](p.labels,opts,va)
            require(addr in opts,"candidate")
            alternate = opts[(opts.index(addr)+1)%len(opts)] if len(opts)>1 else addr+8
            for buf,loc in ((linked,addr),(first,initial or addr),(control,alternate)):
                struct.pack_into("<i",buf,off,loc+a-va-off)
            placements.append(dict(offset=off,kind=k,addend=a,name=name,destination=addr,support=support,
                                   initial=initial or addr,control_destination=alternate,candidates=len(opts)))
        native = read(p.text,va,len(raw))
        require(digest(raw)==row["source_body_sha256"] and digest(native)==row["target_body_sha256"],"prior hashes")
        require(native==linked and native!=control,f"complete match {va:#x}")
        records.append(dict(id=row["id"],length=len(raw),offset=len(output),member=obj.filename,
                            symbol=T["report_name"](sym.name),unlinked_sha256=digest(raw),sha256=digest(linked),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            initial_mismatches=sum(a!=b for a,b in zip(first,native)),fields=placements))
        output.extend(linked)
    report = dict(target_sha256=TARGET,inputs=inputs,rejected_hex=dict(length=old_len,sha256=digest(old_body)),
                  helpers=source,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("deps","cs","original","matrix"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
