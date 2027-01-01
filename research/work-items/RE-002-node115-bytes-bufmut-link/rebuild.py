"""Recover bytes::BufMut integer and float fields through independent one-byte writers."""
import argparse
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
import tempfile

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
CRATE = "1e748733b7cbc798e1434b6ac524f0c1ff2ab456fe201501e6497c8417a4fc33"
PROBE = "6529a8ad5dac5d2133e76f758332bab9db15fb208a5e681214f2d9b1c02e5a48"
PRIOR = "74a05fc57d33bc58afe05cf9770b3578f889d64e75adbdecb8f42ac5b0970572"
CONFIGS = {"split":["-C","codegen-units=8"],"mixed":["-C","codegen-units=1","--cfg","mixed"],
           "single":["-C","codegen-units=1"]}


def build(archive):
    require(digest(archive.read_bytes())==CRATE and digest((PACKET/"writer.rs").read_bytes())==PROBE,
            "crate and probe")
    symbols = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        with tarfile.open(archive) as source:
            source.extractall(root,filter="data")
        folder = root/"bytes-1.11.1"
        require((folder/"LICENSE").read_bytes()==(PACKET/"BYTES-LICENSE").read_bytes(),"license")
        flags = ["rustc","+1.95.0","--target","x86_64-unknown-linux-gnu","--edition=2021",
                 "--crate-type=rlib","-C","opt-level=3","-C","overflow-checks=yes"]
        subprocess.run(flags+["--crate-name","bytes","--cfg",'feature="std"',"--cfg",'feature="default"',
                              "-C","extra-filename=-source","--out-dir",td,str(folder/"src/lib.rs")],check=True)
        library = Z["library"](root,"bytes")
        for mode,options in CONFIGS.items():
            out = root/mode
            out.mkdir()
            subprocess.run(flags+options+["-C","save-temps","--crate-name","dynbuf",
                                         "--extern",f"bytes={root}/libbytes-source.rlib",
                                         "--out-dir",str(out),str(PACKET/"writer.rs")],check=True)
            symbols[mode] = T["objects"](list(sorted(out.glob("*.rcgu.o"))))[0]
    return library,symbols


def registered(p,path):
    registry = path.read_bytes()
    original = (PACKET.parent/"RE-002-node115-revm-alloy-wave18-census/census.json").read_bytes()
    require(digest(registry)==Z["REGISTRY"] and digest(original)==F["CENSUS"]["revm-alloy-wave18"],
            "original records")
    p.reg = {r["start"]:r for r in json.loads(registry)["windows"]}
    p.rows = {}
    keys = {}
    for w in json.loads(original)["windows"]:
        if w["crate"]!="bytes":
            continue
        v = w["start"]
        r = p.reg[v]
        key = w["source_body_sha256"]
        require(w["id"]==r["id"] and key==r["source"]["body_sha256"]!=r["target_body_sha256"] and
                v not in p.rows and w["end"]==r["end"]==p.frames[v],"differing complete FDE")
        layout = [(f["offset"],f["type"],f["addend"],f["width"]) for f in w["relocations"]]
        require(keys.setdefault(key,layout)==layout,"relocation list")
        p.rows[v] = dict(r,alternate_id=r["id"],original_equal=w["raw_equal_bytes"])
    require(len(p.rows)==198 and len(keys)==14,"entire bytes subset")
    return keys


def methods(p,syms,keys,mode):
    p.symbols = syms
    (owner,fn), = [(o,t) for n,(o,t) in syms.items() if F["RESERVE"] in n and t["st_info"]["type"]=="STT_FUNC"]
    size = {"mixed":127,"split":142,"single":111}[mode]
    require(fn["st_size"]==size,"reserve specialization")
    ordered = sorted([(o,t) for n,(o,t) in syms.items() if n.startswith("_ZN5bytes3buf7buf_mut6BufMut")
                      and t["st_info"]["type"]=="STT_FUNC"],key=lambda item:item[1]["st_shndx"])
    require(len({o for o,t in ordered})==1,"one BufMut codegen unit")
    source,sequence,layout = {},[],[]
    for obj,t in ordered:
        sec = obj.get_section(t["st_shndx"])
        raw = sec.data()
        refs = fields(obj,t)
        key = digest(raw)
        require(len(raw)==t["st_size"] and t["st_value"]==0 and sec["sh_addralign"]==16,"method alignment")
        require(all(k in (4,9) and a==-4 and raw[j:j+4]==bytes(4) for j,k,a,s in refs),"source fields")
        if "17has_remaining_mut17h" in t.name:
            require(not refs and len(raw)==18,"has_remaining_mut")
            role = "remaining"
        else:
            (j,k,a,s), = [f for f in refs if f[1]==4]
            x,r = p.resolve(obj,s)
            require(x==owner and r["st_shndx"]==fn["st_shndx"] and raw[j-1]==0xe8,
                    "one shared reserve definition")
            role = "byte" if "6put_i817h" in t.name else "measured"
            if role=="measured" and mode!="single":
                require(key in keys and [(j,k,a,4) for j,k,a,s in refs]==keys[key],"compiled census template")
        source.setdefault(key,(obj,t,raw,refs,role))
        layout.append(dict(symbol=t.name,length=len(raw),unlinked_sha256=key,role=role))
        sequence.append(key)
    if mode=="single":
        require(not set(keys).intersection(source),"negative single-layout template")
        return dict(reserve_length=size,methods=layout)
    require({k for k,v in source.items() if v[-1]=="measured"}==set(keys) and len(source)==16,
            "all methods")
    hits = p.function(owner,fn)[2]
    info = dict(methods=layout,reserve_length=size,reserve_symbol=fn.name,
                reserve_unlinked_sha256=digest(owner.get_section(fn["st_shndx"]).data()),candidates=hits)
    return source,sequence,info


def prove_helpers(p,library):
    (o,t), = [(o,t) for n,(o,t) in library.items() if n.startswith("_ZN5bytes18panic_does_not_fit17h")]
    panic, = p.function(o,t)[2]
    slot = p.slot_for(panic)
    require(panic not in p.rows,"separate bytes panic")
    previous = F["PACKET"]
    data = (previous/"linked-comparison.json").read_bytes()
    require(digest(data)==PRIOR,"earlier reserve report")
    doc = json.loads(data)
    code = (previous/"linked-code.bin").read_bytes()
    short = {}
    for item in doc["records"]:
        if not item["id"].startswith("node115-revm-w18-"):
            continue
        start = int(item["id"].rsplit("-",1)[1],16)
        offset,length = item["offset"],item["length"]
        raw = code[offset:offset+length]
        require(length==127 and digest(raw)==item["linked_sha256"] and read(p.text,start,length)==raw,
                "complete short helper")
        short[start] = item
    require(len(short)==2,"specialized helpers")
    return dict(name=t.name,address=panic,slot=slot,unlinked_sha256=digest(o.get_section(t["st_shndx"]).data())),short

def groups(p,source,sequences):
    # Only frame starts, registry source hashes and the two independent
    # helper bodies enter the run lookup. No measured displacements.
    helper_hits = {}
    for key,(o,t,raw,refs,role) in source.items():
        if role=="measured":
            continue
        candidates = p.function(o,t)[2]
        require(len(candidates)==14,"outside helper count")
        for v in candidates:
            require(v not in p.rows and v not in helper_hits,"outside method")
            helper_hits[v] = key
    occupied = {v:w["source"]["body_sha256"] for v,w in p.rows.items()}
    occupied.update(helper_hits)
    entries = sorted(p.frames)
    order = {v:n for n,v in enumerate(entries)}
    used = set()
    runs = []
    for start in sorted(occupied):
        if start in used:
            continue
        matches = []
        for seq in sequences:
            addresses = entries[order[start]:order[start]+len(seq)]
            if [occupied.get(v) for v in addresses]!=seq:
                continue
            if any(((p.frames[v]+15)&~15)!=u for v,u in zip(addresses,addresses[1:])):
                continue
            require(all(len(source[occupied[v]][2])==p.frames[v]-v for v in addresses),"frame lengths")
            matches.append(addresses)
        chosen, = matches
        require(not used.intersection(chosen),"disjoint runs")
        used.update(chosen)
        runs.append(chosen)
    require(used==set(occupied) and Counter(map(len,runs))=={16:12,17:2},"compiler-order coverage")
    return runs,occupied


def propose(p,compiled,short,panic):
    split,mixed = compiled["split"],compiled["mixed"]
    require(set(split[0])==set(mixed[0]),"identical public methods")
    # Two methods on this little-endian target can be emitted once or twice.
    require(len(mixed[1])==17 and len(split[1])==16 and len(set(mixed[1]))==16,"equivalent aliases")
    runs,index = groups(p,split[0],(split[1],mixed[1]))
    info,predicted,origin = [],{},{}
    for addresses in runs:
        v, = [x for x in addresses if split[0][index[x]][-1]=="byte"]
        check, = [x for x in addresses if split[0][index[x]][-1]=="remaining"]
        require(read(p.text,check,18)==split[0][index[check]][2],"raw remaining method")
        _,_,first,refs,_ = split[0][index[v]]
        (j,k,a,s), = refs
        raw = read(p.text,v,len(first))
        target = v+j-a+struct.unpack_from("<i",raw,j)[0]
        mode, = [name for name,(_,_,meta) in compiled.items() if target in meta["candidates"]]
        source,_,profile = compiled[mode]
        if mode=="mixed":
            require(short[target]["unlinked_sha256"]==profile["reserve_unlinked_sha256"],"short specialization")
            helper = short[target]["id"]
        else:
            helper = F["exact"](p,target)
        _,t,body,anchor_refs,_ = source[index[v]]
        require([(off,kind,add) for off,kind,add,ref in anchor_refs]==[(j,k,a)],"outside relocation geometry")
        linked = bytearray(body)
        struct.pack_into("<i",linked,j,target+a-j-v)
        require(linked==raw and p.frames[v]==v+len(linked),"entire outside byte writer")
        info.append(dict(first=addresses[0],methods=len(addresses),remaining=check,byte_writer=v,
                         byte_sha256=digest(raw),reserve_field=j,helper_id=helper,helper_address=target,mode=mode))
        for x in addresses:
            if x not in p.rows:
                continue
            o,t,raw,refs,_ = source[index[x]]
            proposals = []
            for ref in refs:
                off,kind,add,s = ref
                if kind==4:
                    f = F["field"](ref,"reserve",target,v+j)
                    f["name"] = profile["reserve_symbol"]
                elif s.name=="memcpy":
                    f = F["field"](ref,"memcpy",p.imports[s.name],s.name)
                else:
                    require(s.name==panic["name"],"actual bytes panic symbol")
                    f = F["field"](ref,"panic",panic["slot"],panic["address"])
                proposals.append(f)
            predicted[x] = proposals,[]
            origin[p.rows[x]["id"]] = mode,o.filename,t.name
    require(predicted.keys()==p.rows.keys(),"all registered callers")
    return info,predicted,origin


def compare(args):
    p = S["Placement"](args.archive.parent)
    keys = registered(p,args.registry)
    lib,built = build(args.archive)
    control = methods(p,built["single"],keys,"single")
    compiled = {k:methods(p,built[k],keys,k) for k in ("split","mixed")}
    panic,short = prove_helpers(p,lib)
    runs,predicted,origin = propose(p,compiled,short,panic)
    sources = {k:value[:4] for k,value in compiled["split"][0].items() if k in keys}
    alternatives = []
    for run in runs:
        wrong = next(other["helper_address"] for other in runs if other["helper_address"]!=run["helper_address"]
                     and other["mode"]==run["mode"]) if run["mode"]=="split" else next(t for t in short if t!=run["helper_address"])
        for v,(fields_here,_) in predicted.items():
            if not any(f["support"]==run["byte_writer"]+run["reserve_field"] for f in fields_here):
                continue
            ref, = [f for f in fields_here if f["role"]=="reserve"]
            off = ref["offset"]
            value = struct.pack("<i",wrong+ref["addend"]-v-off)
            target = read(p.text,v+off,4)
            require(value!=target,"same-size alternate helper")
            alternatives.append(dict(id=p.rows[v]["id"],offset=off,alternative=wrong,predicted=value.hex(),
                                     mismatches=sum(x!=y for x,y in zip(value,target))))
    require(len(alternatives)==198,"every caller mutation")
    inputs = dict(registry_sha256=Z["REGISTRY"],archive_sha256=CRATE,probe_sha256=PROBE,
                  reserve_report=PRIOR,census_sha256=F["CENSUS"]["revm-alloy-wave18"],
                  configurations=CONFIGS,profiles={k:w[2] for k,w in compiled.items()},control=control,
                  runs=runs,panic=panic,alternatives=alternatives)
    result = Z["X"]["score"](p,sources,predicted,[],inputs)
    # Report the exact member used for the helper specialization. Both
    # profiles have identical unresolved caller sections and RELA geometry.
    report = json.loads(result["linked-comparison.json"])
    require(len(report["records"])==198 and not result["partial-code.bin"],"whole registered cohort")
    for w in report["records"]:
        w["profile"],w["member"],w["symbol"] = origin[w["id"]]
    result["linked-comparison.json"] = (json.dumps(report,indent=2,sort_keys=True)+"\n").encode()
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("archive",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
