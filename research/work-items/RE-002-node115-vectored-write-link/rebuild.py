"""Resolve Vec<u8>'s vectored writes via an outside scalar writer and location suffix."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
CENSUS = "0051c4f37b083ab59bf51d1e5ba9fd0e430c565a67ee8c6a9226cf99415f8afc"
METHODS = ("14write_vectored","18write_all_vectored","5write")


def sources(p,args):
    registry = args.registry.read_bytes()
    prior = (PACKET.parent/"RE-002-node115-thinlto-wave2-census/census.json").read_bytes()
    require(digest(registry)==Z["REGISTRY"] and digest(prior)==CENSUS,"previous records")
    lock = (PACKET.parent/F["SV"]/"Cargo.lock").read_bytes()
    require(digest(lock)==F["LOCKS"][F["SV"]],"sv1 lock")
    p.reg = {w["start"]:w for w in json.loads(registry)["windows"]}
    records = {w["start"]:w for w in json.loads(prior)["records"]}
    members = [f for f in sorted(args.sv.glob("thinlto_sv1-*.rcgu.o"))
               if f.name.split(".")[1].startswith(("clap-","core-","log4rs-")) and
               f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](members)
    p.rows,p.got_options = {},{}
    source = {}
    locations = []
    owners = set()
    for name in METHODS:
        o,t,raw,refs = F["source"](p,"impl$u20$std..io..Write$u20$for$u20$alloc..vec..Vec",
                                    ".clap-",name) if name=="5write" else vector(p,name)
        owners.add(o)
        v, = p.function(o,t)[2]
        if name=="5write":
            F["exact"](p,v)
            scalar = v,o,t,raw,refs
            continue
        r,w = p.reg[v],records[v]
        require(r["source"]["body_sha256"]==w["source_body_sha256"]==digest(raw)!=
                w["target_body_sha256"]==r["target_body_sha256"] and r["end"]==w["end"]==p.frames[v]==v+len(raw),
                "differing complete registered body")
        expect = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
        require([(j,k,a,4) for j,k,a,s in refs]==expect,"registered fields")
        (obj,loc), = [p.resolve(o,s) for j,k,a,s in refs if k==2]
        require(obj==o,"same compiler object")
        locations.append(loc["st_shndx"])
        p.rows[v] = dict(r,alternate_id=r["id"])
        source[digest(raw)] = (o,t,raw,refs)
    obj, = owners
    location, = set(locations)
    return source,scalar,obj,location


def vector(p,method):
    (obj,t), = [(o,t) for n,(o,t) in p.symbols.items() if ".clap-" in o.filename and
                "impl$u20$std..io..Write$u20$for$u20$alloc..vec..Vec" in n and method+"17h" in n]
    raw = obj.get_section(t["st_shndx"]).data()
    refs = fields(obj,t)
    require(not t["st_value"] and t["st_size"]==len(raw) and
            all(k in (2,4,9) and a==-4 and raw[j:j+4]==bytes(4) for j,k,a,s in refs),"source section")
    return obj,t,raw,refs


def positions(p,obj,num):
    path,line,col = S["R"]["source_location"](obj,{"st_shndx":num})
    is_clap = path.endswith(b"/clap-2.34.0/src/app/parser.rs")
    if is_clap:
        path = b"/z_vendor/clap/src/app/parser.rs"
    else:
        require(path.startswith(b"/rustc/") and path.endswith(b"/core/src/iter/traits/accum.rs"),"sysroot path")
    require(p.ro.count(path+b"\0")==1,"unique target path")
    end = p.ro.index(path+b"\0")+len(path)
    begin = p.ro.rindex(b"\0",0,end)+1 if is_clap else end-len(path)
    data = struct.pack("<QQII",0,end-begin,line,col)
    lo = p.relro["sh_addr"]
    options = [k for k,v in p.slots.items() if v==p.base+begin and lo<=k<=lo+p.relro["sh_size"]-24 and
               read(p.relro,k,24)==data]
    return dict(source=path.decode(),line=line,column=col,candidates=sorted(options))


def suffix(p,obj,location):
    # Enumerate full object sections first, never using a displacement from
    # either measured writer. Require the complete five-section suffix.
    indices = [i for i,sec in enumerate(obj.iter_sections()) if sec.name.startswith(".data.rel.ro")
               and i<=location][-5:]
    sizes = [obj.get_section(i)["sh_size"] for i in indices]
    require(sizes==[24,24,24,32,24],"descriptor and vtable suffix")
    desc = [positions(p,obj,i) for i in indices[:3]+indices[-1:]]
    small = obj.get_section(indices[3]).data()
    (j,k,a,s), = fields(obj,{"st_shndx":indices[3]})
    require((j,k,a)==(24,1,0),"Debug method slot")
    _,t,hits = p.function(obj,s)
    choices = []
    for addr in desc[-1]["candidates"]:
        if any(addr-32-24*(3-i) not in desc[i]["candidates"] for i in range(3)):
            continue
        if small==read(p.relro,addr-32,32) and p.slots.get(addr-8) in hits:
            choices.append(addr)
    selected, = choices
    require(len(desc[-1]["candidates"])==27,"accum location set")
    return dict(selected=selected,descriptors=desc,debug_symbol=T["report_name"](t.name),
                debug_target=p.slots[selected-8],debug_table_sha256=digest(small))


def scalar_anchor(p,scalar):
    v,o,t,raw,refs = scalar
    code = read(p.text,v,len(raw))
    (j,k,a,s), = [ref for ref in refs if ref[1]==4]
    require(F["RESERVE"] in s.name and code[j-1]==0xe8,"scalar reserve")
    callee = v+j-a+struct.unpack_from("<i",code,j)[0]
    require(callee in p.function(o,s)[2],"source-compatible reserve")
    helper = F["exact"](p,callee)
    candidate = bytearray(raw)
    for off,kind,add,target in refs:
        dst = callee if kind==4 else p.imports[target.name]
        struct.pack_into("<i",candidate,off,dst+add-v-off)
    require(candidate==code,"full scalar writer")
    return dict(id=p.reg[v]["id"],address=v,offset=j,target=callee,helper_id=helper,symbol=s.name,
                unlinked_sha256=digest(raw),linked_sha256=digest(candidate))

def method_table(p,obj,scalar):
    # Check method membership independently of the writers' own operands.
    matches = []
    for i,section in enumerate(obj.iter_sections()):
        if not section.name.startswith(".data.rel.ro") or section["sh_size"]!=80:
            continue
        refs = fields(obj,{"st_shndx":i})
        if any("14write_vectored17h" in s.name for j,k,a,s in refs):
            matches.append((section.data(),refs))
    (raw,refs), = matches
    require([j for j,k,a,s in refs]==[0,24,32,40,48,56,64,72] and
            all((k,a)==(1,0) for j,k,a,s in refs),"Write vtable shape")
    slot, = [k for k,v in p.slots.items() if v==scalar["address"]]
    base = slot-24
    require(read(p.relro,base,80)==raw,"complete file table")
    items = []
    for j,k,a,s in refs:
        address = p.slots[base+j]
        _,t,hits = p.function(obj,s)
        compatible = address in hits
        info = dict(offset=j,symbol=T["report_name"](t.name),destination=address,
                    source_length=t["st_size"],target_length=p.frames[address]-address,
                    compatible=compatible)
        if not compatible:
            require(j==72 and "9write_fmt17h" in t.name,"expected write_fmt disagreement")
            alternatives = set()
            for name,(o,y) in p.symbols.items():
                if ".log4rs-" not in o.filename or not name.startswith("_ZN3std2io5Write9write_fmt17h"):
                    continue
                if y["st_size"]!=info["target_length"]:
                    continue
                try:
                    candidates = p.function(o,y)[2]
                except ValueError:
                    continue
                if address in candidates:
                    alternatives.add(digest(o.get_section(y["st_shndx"]).data()))
            alternative, = alternatives
            require(p.reg[address]["source"]["body_sha256"]==alternative,"alternate source body")
            info.update(alternate_unlinked_sha256=alternative,alternate_id=p.reg[address]["id"])
        items.append(info)
    require(all(v in [item["destination"] for item in items] for v in p.rows),"both vector methods")
    return dict(address=base,sha256=digest(raw),length=80,slots=items),raw


def compare(args):
    p = S["Placement"](args.sv)
    compiled,scalar,obj,location = sources(p,args)
    anchor = scalar_anchor(p,scalar)
    clue = suffix(p,obj,location)
    table,blob = method_table(p,obj,anchor)
    predicted = {}
    for v,r in sorted(p.rows.items()):
        o,t,raw,refs = compiled[r["source"]["body_sha256"]]
        proposals = []
        for ref in refs:
            j,k,a,s = ref
            if k==4:
                require(s.name==anchor["symbol"],"same source symbol")
                out = F["field"](ref,"reserve",anchor["target"],anchor["address"]+anchor["offset"])
            elif k==2:
                out = F["field"](ref,"location",clue["selected"],clue["selected"]-104)
            elif s.name=="memcpy":
                out = F["field"](ref,"import",p.imports[s.name],s.name)
            else:
                require(s.name.endswith("panic_const_add_overflow"),"overflow branch")
                slot = Z["H"]["G"]["core_slot"](p,*p.resolve(o,s))
                out = F["field"](ref,"overflow",slot,p.got[slot])
            proposals.append(out)
        predicted[v] = proposals,[]
    negative = []
    for v,r in p.rows.items():
        raw = compiled[r["source"]["body_sha256"]][2]
        r["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
        loc, = [f for f in predicted[v][0] if f["role"]=="location"]
        for other in clue["descriptors"][-1]["candidates"]:
            if other==clue["selected"]:
                continue
            j = loc["offset"]
            wrong = struct.pack("<i",other+loc["addend"]-j-v)
            require(wrong!=read(p.text,v+j,4),"alternate descriptor")
            negative.append(dict(id=r["id"],offset=j,alternative=other,predicted=wrong.hex()))
    inputs = dict(baseline_sha256=Z["REGISTRY"],census=CENSUS,lock=F["LOCKS"][F["SV"]],outside=anchor,
                  suffix=clue,method_table=table,other_locations=negative)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==2,"both writes")
    result["method-table.bin"] = blob
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("sv",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
