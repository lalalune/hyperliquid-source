"""Rebuild vendored memchr callers and distinguish aliases by their complete callees."""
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
B = runpy.run_path(str(PACKET.parent/"RE-002-node115-blake3-rust-link/rebuild.py"))
X,H,S,T,Y,digest,fields,require,read = (Z[k] for k in ("X","H","S","T","Y","digest","fields","require","read"))
CRATES = {"2.8.2":"88904434abc2901f197fe8cc55f0445e7ded921dba5911dad2e2b39b48e663c4",
          "2.8.3":"cf8baf1c55e62ffcace7a9f06f4bd9cd3f0c4beb022d3b367256b91b87513d98"}
REPORTS = {"vendor":"cf08908c4648115c71f5e323737047eb7ee0f0e5dc1a80ba7e33d9ec88c66f94",
           "vendor-overflow":Z["CENSUS"],
           "thinlto-std-vendor":"422963cb59ad7cf883aaa834cf1ba20e9ee13719cc46ad61abbf4e92c8bd05c5"}


def compile_sources(version,archive):
    require(digest(archive.read_bytes())==CRATES[version],"crates.io archive")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        with tarfile.open(archive) as package:
            package.extractall(root,filter="data")
        source = root/f"memchr-{version}"
        require((source/"LICENSE-MIT").read_bytes()==(PACKET/"MEMCHR-LICENSE-MIT").read_bytes(),"license")
        subprocess.run(["rustc","+1.95.0","--crate-name","memchr","--crate-type","rlib","--edition=2021",
                        "--target","x86_64-unknown-linux-gnu","-C","opt-level=3","-C","overflow-checks=yes",
                        "-C",f"extra-filename=-{version}","--cfg",'feature="std"',"--cfg",'feature="alloc"',
                        "--cfg",'feature="default"',"--out-dir",tmp,str(source/"src/lib.rs")],check=True)
        return Z["library"](root,"memchr")


def inputs(p,args):
    registry = args.registry.read_bytes()
    require(digest(registry)==Z["REGISTRY"],"registry")
    reg = {r["start"]:r for r in json.loads(registry)["windows"]}
    reports = {}
    for label,sha in REPORTS.items():
        data = (PACKET.parent/f"RE-002-node115-{label}-census/census.json").read_bytes()
        require(digest(data)==sha,"census")
        reports[label] = json.loads(data)["records"]
    rows,seen = {},{}
    for label in ("vendor","vendor-overflow"):
        for w in reports[label]:
            if w["crate"]!="memchr":
                continue
            v = w["start"]
            r = reg[v]
            require(r["source"]["body_sha256"]==w["source_body_sha256"]!=
                    r["target_body_sha256"]==w["target_body_sha256"] and
                    v not in rows and r["end"]==p.frames[v]==w["end"],"registered differing FDE")
            rows[v] = dict(r,alternate_id=r["id"])
            seen[v] = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
    require(len(seen)==11,"vendored scope")
    p.rows = rows
    require(digest((PACKET.parent/Y["HARNESS"]/"Cargo.lock").read_bytes())==Y["LOCK"],"support lock")
    deps = [f for f in sorted(args.enc.glob("w7_serde_json_rmp_exact-*.rcgu.o"))
            if f.name.split(".")[1].startswith(("std_detect-","core-")) and f.read_bytes()[:4]==b"\x7fELF"]
    runtime,_ = T["objects"](deps)
    p.symbols = runtime
    detect, = [r for r in reports["thinlto-std-vendor"] if r["symbol"].endswith("5cache21detect_and_initialize")]
    require(detect["start"] not in p.rows,"outside detector")
    slots = B["cpu"](detect,runtime,p.slot_for,p.got,p.text,p.by_length)
    p.got_options = {}
    for op in ("add","sub"):
        name, = [k for k in runtime if k.endswith(f"24panic_const_{op}_overflow")]
        slots[name] = H["G"]["core_slot"](p,*runtime[name])
    return seen,slots,runtime


def body_candidates(members):
    byhash = defaultdict(list)
    for name,(o,t) in sorted(members.items()):
        if t["st_info"]["type"]!="STT_FUNC" or "6memchr4arch" not in name:
            continue
        raw = o.get_section(t["st_shndx"]).data()
        byhash[digest(raw)].append((o,t,raw,fields(o,t)))
    return byhash


def callee_set(p,obj,refs):
    # Forward and reverse wrappers sometimes compile identically. Require
    # every referenced code section to have a complete compatible FDE.
    edges = {}
    for j,k,a,s in refs:
        if k not in (2,4):
            continue
        o,t = p.resolve(obj,s)
        sec = o.get_section(t["st_shndx"])
        if not sec.name.startswith(".text."):
            continue
        try:
            _,_,hits = p.function(o,t)
        except ValueError as error:
            if not str(error).startswith("no matching callee "):
                raise
            hits = []
        edges[j] = dict(symbol=sec.name[6:],unlinked_sha256=digest(sec.data()),hits=hits)
    return edges


def descriptor(p,version,owner,t):
    path,line,col = S["R"]["source_location"](owner,t)
    suffix = path.split(f"/memchr-{version}/".encode())[1]
    require(suffix in (b"src/arch/generic/memchr.rs",b"src/vector.rs"),"memchr location")
    name = b"/z_vendor/memchr/"+suffix
    require(p.ro.count(name+b"\0")==1,"unique vendored path")
    end = p.ro.index(name+b"\0")+len(name)
    start = p.ro.rindex(b"\0",0,end)+1
    expected = struct.pack("<QQII",0,end-start,line,col)
    lo = p.relro["sh_addr"]
    found = [k for k,v in p.slots.items() if v==p.base+start and lo<=k<=lo+p.relro["sh_size"]-24
             and read(p.relro,k,24)==expected]
    return f"{suffix.decode()}:{line}:{col}",found


def propose(p,version,seen,slots,runtime,members):
    p.symbols = {**runtime,**members}
    byhash = body_candidates(members)
    sources,proposals,aliases = {},{},[]
    for v,w in sorted(p.rows.items()):
        key = w["source"]["body_sha256"]
        qualified = []
        for obj,t,raw,refs in byhash[key]:
            require(len(raw)==t["st_size"]==w["end"]-v and not t["st_value"],"complete section")
            require([(j,k,a,4) for j,k,a,s in refs]==seen[v] and
                    all(raw[j:j+4]==bytes(4) for j,k,a,s in refs),"typed fields")
            edges = callee_set(p,obj,refs)
            keep = all(len(edge["hits"])==1 for edge in edges.values())
            if len(byhash[key])>1:
                aliases.append(dict(id=w["id"],symbol=t.name,eligible=keep,callees=edges))
            if keep:
                qualified.append((obj,t,raw,refs,edges))
        (obj,t,raw,refs,edges), = qualified
        require(key not in sources,"unique caller")
        sources[key] = obj,t,raw,refs
        proposed,missing = [],[]
        for j,k,a,s in refs:
            if j in edges:
                role,name = "callee",edges[j]["symbol"]
                dst, = edges[j]["hits"]
                require(dst!=v and p.rows[dst]["source"]["body_sha256"]==edges[j]["unlinked_sha256"],
                        "separate registered callee")
            elif k==9 and s.name in slots:
                role,name,dst = "got",s.name,slots[s.name]
            elif k==9:
                owner,sym = p.resolve(obj,s)
                sec = owner.get_section(sym["st_shndx"])
                require(sec.name.startswith(".data.") and sec.data()==bytes(8),"dispatch pointer")
                (off,kind,add,entry), = fields(owner,sym)
                require((off,kind,add)==(0,1,0) and entry.name==t.name,"initial function")
                init, = [pos for pos,value in p.slots.items() if value==v and pos not in p.got]
                role,name,dst = "dispatch",sec.name[6:],p.slot_for(init)
            else:
                require(k==2,"location reference")
                name,opts = descriptor(p,version,*p.resolve(obj,s))
                if not opts:
                    missing.append((j,name))
                    continue
                dst, = opts
                role = "location"
            proposed.append(dict(offset=j,kind=k,addend=a,name=name,role=role,basis="direct",destination=dst))
        proposals[v] = proposed,missing
    return sources,proposals,aliases


def compare(args):
    p = S["Placement"](args.enc)
    seen,slots,runtime = inputs(p,args)
    runs = {}
    for version,path in zip(CRATES,(args.primary,args.control)):
        members = compile_sources(version,path)
        runs[version] = propose(p,version,seen,slots,runtime,members)
    # No caller operand is compared until all choices for both builds are frozen.
    for v,w in p.rows.items():
        raw = runs["2.8.2"][0][w["source"]["body_sha256"]][2]
        w["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
    outputs = {}
    for version,(sources,proposed,aliases) in runs.items():
        meta = dict(compiler="rustc 1.95.0",version=version,crate_sha256=CRATES[version],
                    baseline_sha256=Z["REGISTRY"],reports=REPORTS,support_lock=Y["LOCK"],
                    helpers=slots,aliases=aliases)
        data = X["score"](p,sources,proposed,[],meta)
        linked = json.loads(data["linked-comparison.json"])
        other = json.loads(data["partial-comparison.json"])
        require(not other["rejected"] and not other["untouched"],"unexplained displacement")
        if version=="2.8.2":
            require(len(linked["records"])==11 and not other["records"],"all vendored callers")
            outputs = {"linked-comparison.json":data["linked-comparison.json"],"linked-code.bin":data["linked-code.bin"]}
        else:
            gaps = [reason for r in other["records"] for j,reason in r["unresolved"]]
            require(len(linked["records"])==9 and gaps==["src/arch/generic/memchr.rs:1215:13"]*2,
                    "control descriptor mismatch")
            other.update(version=version,crate_sha256=CRATES[version],complete_ids=[r["id"] for r in linked["records"]])
            outputs["control-comparison.json"] = (json.dumps(other,indent=2,sort_keys=True)+"\n").encode()
            outputs["control-code.bin"] = data["partial-code.bin"]
    return outputs


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("registry","enc","primary","control"):
        parser.add_argument(arg,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
