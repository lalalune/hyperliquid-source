"""Use adjacent outside itoa writers to place their shared constants in signed callers."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
Z = runpy.run_path(str(PACKET.parent/"RE-002-node115-serde-json-reader-link/rebuild.py"))
X,H,S,T,digest,fields,require,read = (Z[k] for k in ("X","H","S","T","digest","fields","require","read"))
CRATE = "49f1f14873335454500d59611f1cf4a4b0f786f9ac11f4312a78e4cf2566695b"
WRITERS = "48dd4b376965de8d71f1b0917413b473c01ef4f97c845498243297b89df10431"
WAVES = {
    5:("w5_alloc_collections","8d1aa7eb2e738fd10eb7375fd228dfe256898fb6fc7c9e67861868230229c7f2",
       "1c5854a3983ffe830a2ae12d8d7b7e5efd62830c505488dd7b5940340b8dbc48"),
    6:("w6_chrono_ruint_keccak_itoa","ddd2349f0fb3032c59eaa9bf945ecc075bdef335e273dc5bf72a75940d999f81",
       "32337eb8173e5eed73c399f86d0a281105f1525a37d41f4bbdef714d85b723aa")}
KINDS = ["i32","i64","u32","u64"]


def compile_sources(archive):
    require(digest(archive.read_bytes())==CRATE and digest((PACKET/"writers.rs").read_bytes())==WRITERS,
            "itoa release and probe")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        with tarfile.open(archive) as package:
            package.extractall(tmp,filter="data")
        source = tmp/"itoa-1.0.11"
        require((source/"LICENSE-MIT").read_bytes()==(PACKET/"ITOA-1.0.11-LICENSE-MIT").read_bytes(),"license")
        flags = ["rustc","+1.95.0","--target","x86_64-unknown-linux-gnu","-C","opt-level=3",
                 "-C","overflow-checks=yes","--out-dir",td]
        subprocess.run(flags+["--crate-type=rlib","--edition=2018","--crate-name","itoa",str(source/"src/lib.rs")],
                       check=True)
        subprocess.run(flags+["--crate-type=lib","--emit=obj","--edition=2021","--crate-name","writers",
                              "--extern",f"itoa={tmp}/libitoa.rlib",str(PACKET/"writers.rs")],check=True)
        return T["objects"]([tmp/"writers.o"])[0]


def templates(p,args):
    symbols = compile_sources(args.archive)
    result = {}
    for kind in KINDS:
        marker = "for$u20$"+kind+"$GT$5write17h"
        (obj,t), = [(o,t) for name,(o,t) in symbols.items() if "itoa..private..Sealed" in name and marker in name]
        sec = obj.get_section(t["st_shndx"])
        raw = sec.data()
        refs = fields(obj,t)
        require(t["st_size"]==len(raw) and not t["st_value"] and sec["sh_addralign"]==16,
                "complete aligned writer")
        require([k for j,k,a,s in refs]==[2,2,2,2,9,2,9] and
                all(a==-4 and raw[j:j+4]==bytes(4) for j,k,a,s in refs),"writer relocation shape")
        result[kind] = obj,t,raw,refs
    order = [t["st_shndx"] for o,t,b,r in result.values()]
    require(order==sorted(order),"compilation order")
    p.symbols = symbols
    return result


def metadata(p,obj,refs,version):
    digit, = {s["st_shndx"] for j,k,a,s in refs[:3]}
    section = obj.get_section(digit)
    literal = section.data()
    require(section.name.startswith(".rodata.") and len(literal)==200 and
            literal==b"".join(f"{n:02d}".encode() for n in range(100)),"ordered decimal table")
    loc, = {s["st_shndx"] for j,k,a,s in refs[3:] if k==2}
    path,line,col = S["R"]["source_location"](obj,refs[3][3])
    require(path.endswith(f"/itoa-{version}/src/lib.rs".encode()),"itoa path")
    suffix = b"/z_vendor/itoa/src/lib.rs"
    require(p.ro.count(suffix+b"\0")==1,"unique deployed path")
    end = p.ro.index(suffix+b"\0")+len(suffix)
    start = p.ro.rindex(b"\0",0,end)+1
    shape = struct.pack("<QQII",0,end-start,line,col)
    lo = p.relro["sh_addr"]
    sites = sorted(k for k,v in p.slots.items() if v==p.base+start and lo<=k<=lo+p.relro["sh_size"]-24
                   and read(p.relro,k,24)==shape)
    tables = []
    off = -1
    while (off:=p.ro.find(literal,off+1))!=-1:
        tables.append(p.base+off)
    return dict(digit_section=digit,location_section=loc,table_sha256=digest(literal),tables=tables,
                location=f"src/lib.rs:{line}:{col}",sites=sites)


def baseline(p,args,compiled):
    blob = args.registry.read_bytes()
    require(digest(blob)==Z["REGISTRY"],"registry baseline")
    registry = {r["start"]:r for r in json.loads(blob)["windows"]}
    p.rows = {}
    old,slots = {},{}
    for n,(stem,sha,lock) in WAVES.items():
        folder = PACKET.parent/f"RE-002-node115-rust-vendor-wave{n}-census"
        census = (folder/"census.json").read_bytes()
        require(digest(census)==sha and digest((folder/stem/"Cargo.lock").read_bytes())==lock,"previous builds")
        files = [f for f in sorted(args.deps.glob(stem+"-*.rcgu.o"))
                 if f.name.split(".")[1].startswith((stem,"core-")) and f.read_bytes()[:4]==b"\x7fELF"]
        support,_ = T["objects"](files)
        p.symbols.update(support)
        if n==5:
            p.got_options = {}
            for op in ("add","sub"):
                name, = [k for k in support if k.endswith(f"24panic_const_{op}_overflow")]
                slots[name] = H["G"]["core_slot"](p,*support[name])
        for w in json.loads(census)["records"]:
            if w["crate"]!="itoa":
                continue
            v = w["start"]
            row = registry[v]
            key = row["source"]["body_sha256"]
            kind, = [typ for typ,(o,t,raw,refs) in compiled.items() if digest(raw)==key]
            obj,t,raw,refs = compiled[kind]
            require(v not in p.rows and kind.startswith("i") and w["build"]==stem and
                    p.frames[v]==row["end"]==w["end"]==v+len(raw) and
                    key==w["source_body_sha256"]!=row["target_body_sha256"]==w["target_body_sha256"],"prior FDE")
            expected = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
            require([(j,k,a,4) for j,k,a,s in refs]==expected,"prior typed relocations")
            p.rows[v] = dict(row,alternate_id=row["id"],kind=kind)
            if kind in old:
                continue
            marker = "$"+kind+"$u20$as$u20$itoa..IntegerPrivate"
            (o,t), = [(o,t) for name,(o,t) in support.items() if marker in name]
            prior = o.get_section(t["st_shndx"]).data()
            require(raw==prior and [(j,k,a,4) for j,k,a,s in fields(o,t)]==expected,"old source bytes")
            meta = metadata(p,o,fields(o,t),"0.4.8")
            require(not meta["sites"],"old location should remain unsupported")
            old[kind] = dict(version="0.4.8",location=meta["location"],unlinked_sha256=key,locations=meta["sites"])
    require(len(p.rows)==7 and len(old)==2 and all(p.got[a] not in p.rows for a in slots.values()),"scope")
    return old,slots

def qualify(p,compiled,meta,slots):
    # The seven signed FDEs contribute no operands. Check every unsigned
    # candidate, including both panic destinations and all data references.
    helpers = {}
    for kind in ("u32","u64"):
        obj,t,raw,refs = compiled[kind]
        _,_,hits = p.function(obj,t)
        for v in hits:
            require(v not in p.rows and v not in helpers,"outside helper")
            code = read(p.text,v,len(raw))
            require(p.frames[v]==v+len(raw),"outside extent")
            candidate = bytearray(raw)
            choices = defaultdict(set)
            for j,k,a,s in refs:
                dst = v+j-a+struct.unpack_from("<i",code,j)[0]
                if k==9:
                    require(dst==slots[s.name],"outside core slot")
                else:
                    role = "tables" if s["st_shndx"]==meta[kind]["digit_section"] else "sites"
                    require(dst in meta[kind][role],"outside data")
                    choices[role].add(dst)
                struct.pack_into("<i",candidate,j,dst+a-j-v)
            require(candidate==code and all(len(vals)==1 for vals in choices.values()),"outside writer")
            helpers[v] = dict(kind=kind,address=v,length=len(raw),unlinked_sha256=digest(raw),target_sha256=digest(code),
                              table=next(iter(choices["tables"])),location=next(iter(choices["sites"])))
    require(len(helpers)==22,"unsigned support only")
    return helpers


def runs(p,helpers):
    # Maximal increasing subruns of the compiler section order.
    # A boundary may include alignment padding only.
    members = {v:w["kind"] for block in (p.rows,helpers) for v,w in block.items()}
    seq = []
    order = {v:k for k,v in enumerate(sorted(p.frames))}
    for v,kind in sorted(members.items()):
        if not seq or ((p.frames[prev]+15)&~15)!=v or KINDS.index(members[prev])>=KINDS.index(kind):
            seq.append([])
        else:
            require(order[prev]+1==order[v],"only alignment between consecutive functions")
        seq[-1].append(v)
        prev = v
    return [group for group in seq if any(v in p.rows for v in group)]


def predict(p,compiled,meta,slots,helpers):
    labels,_,_ = S["external_refs"](p.text,p.rows,set())
    clusters = runs(p,helpers)
    proposals = {}
    shared,isolated = 0,0
    for group in clusters:
        for v in group:
            if v not in p.rows:
                continue
            kind = p.rows[v]["kind"]
            obj,t,raw,refs = compiled[kind]
            peer = [x for x in group if x in helpers and helpers[x]["kind"]=="u"+kind[1:]]
            if peer:
                support, = peer
                other = helpers[support]
                alias = meta[other["kind"]]
                require(all(meta[kind][a]==alias[a] for a in ("location_section","digit_section","location","sites")),
                        "same compiler sections")
                require({helpers[x]["table"] for x in group if x in helpers}=={other["table"]},"shared group table")
                basis,table,loc = "direct",other["table"],other["location"]
                shared += 1
            else:
                require(len(group)==1,"isolated caller")
                table, = [x for x in meta[kind]["tables"] if not labels[x]]
                loc, = [x for x in meta[kind]["sites"] if not labels[x]]
                basis,support = "trial",None
                isolated += 1
            proposed = []
            for j,k,a,s in refs:
                if k==9:
                    role,name,dst = "got",s.name,slots[s.name]
                elif s["st_shndx"]==meta[kind]["digit_section"]:
                    role,name,dst = "table",meta[kind]["table_sha256"],table
                else:
                    role,name,dst = "location",meta[kind]["location"],loc
                f = dict(offset=j,kind=k,addend=a,name=name,role=role,destination=dst,basis="direct" if k==9 else basis)
                if k!=9:
                    f["support"] = support
                proposed.append(f)
            proposals[v] = proposed,[]
    require((shared,isolated)==(6,1),"placement classes")
    return clusters,proposals


def alternatives(p,compiled,helpers,proposals):
    # Even correct contents do not license arbitrary addresses. Relink with
    # another authenticated same-width writer that uses distinct copies.
    archive,controls = bytearray(),[]
    for v,(items,_) in proposals.items():
        w = p.rows[v]
        kind = w["kind"]
        other = min((h for h in helpers.values() if h["kind"]=="u"+kind[1:]
                    and h["table"]!=items[0]["destination"] and h["location"]!=items[3]["destination"]),
                    key=lambda h:(abs(h["address"]-v),h["address"]))
        raw = bytearray(compiled[kind][2])
        for f in items:
            target = f["destination"] if f["role"]=="got" else other[f["role"]]
            struct.pack_into("<i",raw,f["offset"],target+f["addend"]-v-f["offset"])
        controls.append(dict(id=w["id"],support=other["address"],offset=len(archive),length=len(raw),
                             sha256=digest(raw)))
        archive.extend(raw)
    return bytes(archive),controls


def compare(args):
    p = S["Placement"](args.deps)
    compiled = templates(p,args)
    old,slots = baseline(p,args,compiled)
    meta = {k:metadata(p,o,refs,"1.0.11") for k,(o,t,raw,refs) in compiled.items()}
    helpers = qualify(p,compiled,meta,slots)
    clusters,predicted = predict(p,compiled,meta,slots,helpers)
    archive,controls = alternatives(p,compiled,helpers,predicted)
    sources = {digest(raw):(o,t,raw,refs) for o,t,raw,refs in compiled.values()}
    for v,w in p.rows.items():
        raw = sources[w["source"]["body_sha256"]][2]
        w["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
    evidence = dict(baseline_sha256=Z["REGISTRY"],version="1.0.11",archive_sha256=CRATE,writers_sha256=WRITERS,
                    earlier=old,inputs=WAVES,metadata=meta,outside_helpers=helpers,clusters=clusters,slots=slots)
    result = X["score"](p,sources,predicted,[],evidence)
    require(len(json.loads(result["linked-comparison.json"])["records"])==7,"signed callers")
    for v,control in zip(predicted,controls):
        pos,n = control["offset"],control["length"]
        control["mismatches"] = sum(a!=b for a,b in zip(archive[pos:pos+n],read(p.text,v,n)))
        require(control["mismatches"]>=5,"duplicate substitution")
    result["control-code.bin"] = archive
    result["control-comparison.json"] = (json.dumps(dict(target_sha256=S["TARGET"],records=controls),
                                                   indent=2,sort_keys=True)+"\n").encode()
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("registry","deps","archive"):
        parser.add_argument(key,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
