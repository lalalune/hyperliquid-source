"""Place the Alloy 2.5 hashbrown reserve and insertion families against node 115."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-seed-link/rebuild.py"))
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-hashbrown-reserve-link/rebuild.py"))
F,Z,S,T,digest,fields,require,read,W4,W4_RECORDS,W4_CODE = (
    H[k] for k in ("F","Z","S","T","digest","fields","require","read","W4","W4_RECORDS","W4_CODE"))
LOCK = "e1816dc1d858037ab3d1ec08ceac4c05aa40065b36db2c2932586414fc230e22"
MANIFEST = "3c9691bb559bcd866e48787fa5c85c615fdf5f7fc40ff359a58faaa64692c3e4"
PREVIOUS = "c80d372a94d119a6e518a477b59cf1f83b32e9eb36f93de05a44846e5a2f216d"
HARNESS = PACKET.parent/"RE-002-node115-thinlto-wave3-census/w3_alloy25"


def sources(p,args):
    lock = HARNESS/"Cargo.lock"
    require(digest(lock.read_bytes())==LOCK and digest(lock.with_name("Cargo.toml").read_bytes())==MANIFEST,
            "locked W3 Alloy harness")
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
        if w["crate"]!="hashbrown" or size not in (603,654,428,1066):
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
    names = ("thinlto_w3_alloy25","revm_database-","revm_precompile-","foldhash-","hashbrown-",
             "alloy_rpc_types_eth-","core-","alloc-")
    paths = [f for f in sorted(args.deps.glob("thinlto_w3_alloy25-*.rcgu.o")) if f.name.split(".")[1].startswith(names)]
    p.symbols,_ = T["objects"](paths)
    compiled = {}
    for name,(obj,t) in sorted(p.symbols.items()):
        if t["st_info"]["type"]!="STT_FUNC":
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
    require(len(p.rows)==11 and set(compiled)==set(wanted) and len(wanted)==4,"four original templates")
    return compiled,originals


def imports(p):
    raw = (PACKET.parent/"RE-002-node115-native-libs-wave3-tls-census/census.json").read_bytes()
    r, = [w for w in json.loads(raw)["records"] if w["symbol"]=="_rjem_mallocx"]
    v = r["start"]
    require(v not in p.rows and p.frames[v]==r["end"] and
            digest(read(p.text,v,r["end"]-v))==r["target_body_sha256"],"named mallocx")
    p.imports[r["symbol"]] = p.slot_for(v)
    elf = p.text.elffile
    syms = elf.get_section_by_name(".dynsym")
    p.imports["memmove"], = [r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                            if r["r_info_type"]==6 and syms.get_symbol(r["r_info_sym"]).name=="memmove"]
    return dict(census=digest(raw),mallocx=v)


def panic(p,compiled):
    references = set()
    for obj,t,body,refs in compiled.values():
        for ref in refs:
            j,k,a,s = ref
            if k==9 and s.name.endswith("9panic_fmt"):
                references.add(R["static_link"](p,obj,ref,{})["destination"])
            if k==2:
                o,d = p.resolve(obj,s)
                if o.get_section(d["st_shndx"]).name.startswith(".data.rel.ro"):
                    path,line,col = S["R"]["source_location"](o,d)
                    require((path,line,col)==(b"/rust/deps/hashbrown-0.16.1/src/raw/mod.rs",37,40),
                            "Rust sysroot hashbrown location")
    slot, = references
    options = set()
    for v,addr in p.slots.items():
        if p.ro[addr-p.base:addr-p.base+len(path)]==path and p.relro["sh_addr"]<=v<p.relro["sh_addr"]+p.relro["sh_size"]-24:
            if read(p.relro,v,24)==struct.pack("<QQII",0,len(path),line,col):
                options.add(v)
    location, = options
    code,base = bytearray(p.text.data()),p.text["sh_addr"]
    for v in p.omit:
        code[v-base:p.frames[v]-base] = bytes(p.frames[v]-v)
    frames,sites = sorted(p.frames),[]
    pattern = b"\x48\x8d\x3d....\x48\x8d\x15....\xbe\x39\0\0\0\xff\x15"
    for m in re.finditer(pattern,code,re.S):
        q = m.start()+base
        literal,loc,ptr = [q+j+4+struct.unpack_from("<i",code,m.start()+j)[0] for j in (3,10,21)]
        if loc!=location or ptr!=slot or p.ro[literal-p.base:literal-p.base+len(R["OVERFLOW"])]!=R["OVERFLOW"]:
            continue
        fn = frames[bisect_right(frames,q)-1]
        if fn not in p.rows and q+25<=p.frames[fn]:
            sites.append(dict(va=fn,site=q,literal=literal))
    chosen, = {w["literal"] for w in sites}
    require(len({w["va"] for w in sites})>=2,"outside panic witnesses")
    return dict(path=path.decode(),line=line,column=col,slot=slot,descriptor=location,literal=chosen,witnesses=sites)


def helpers(p,compiled,storage):
    funcs = {}
    for o,t,b,refs in compiled.values():
        for j,k,a,s in refs:
            if (k==4 and s.name!="_Unwind_Resume") or (len(b),j)==(1066,139):
                x,y,hits = p.function(o,s)
                funcs[y["st_size"]] = x,y,sorted(hits)
    require(set(funcs)=={81,124,171,182,191,654},"helper kinds")
    pairs = []
    a,b,small = funcs[81]
    c,d,large = funcs[182]
    require(len(small)==len(large)==12 and not fields(c,d),"paired cleanups")
    field, = fields(a,b)
    require(field[-1].name=="_rjem_sdallocx","deallocator")
    for l,s in zip(large,small,strict=True):
        require(s==l+192 and s not in p.rows and l not in p.rows,"adjacent cleanups")
        want = bytearray(a.get_section(b["st_shndx"]).data())
        struct.pack_into("<i",want,field[0],p.imports[field[-1].name]+field[2]-s-field[0])
        require(read(p.text,s,len(want))==want,"complete small cleanup")
        pairs.append([l,s])
    closures = []
    x,y,opts = funcs[124]
    for v in opts:
        require(v not in p.rows,"outside closure")
        edges = {}
        for j,k,a,s in fields(x,y):
            dst = v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0]
            if k==9:
                require(s.name==storage["static"] and dst==storage["slot"],"same shared seed")
            else:
                require(k==4 and dst in funcs[171][2] and dst in p.function(x,s)[2],"closure refers to hash")
            edges[k] = dst
        closures.append([v,edges[4]])
    require(len(closures)==2 and len({r[1] for r in closures})==2,"distinct closure and hash couples")
    return dict(pairs=pairs,closures=closures,options={n:vs for n,(_,_,vs) in funcs.items()})


def swap_blocks(data,v):
    md = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    ops = list(md.disasm(data,v))
    require(sum(i.size for i in ops)==len(data)==531 and ops[-1].mnemonic=="ret" and
            all(i.mnemonic!="call" for i in ops),"complete leaf")
    ins = [(i.mnemonic,i.op_str) for i in ops]
    require(ins[:3]==[("mov","rax, rdx"),("shr","rax, 3"),("cmp","rdx, 0x40")] and
            ("and","rax, 7") in ins,"word count and byte tail")
    def address(base,disp):
        return "["+base+(f" + {hex(disp)}" if disp else "")+"]"

    sites = []
    for block in range(0,192,32):
        span = []
        for base,reg in (("rdi",0),("rsi",2)):
            for lane in range(2):
                span.append(("movups",f"xmm{reg+lane}, xmmword ptr "+address(base,block+lane*16)))
        for base,reg in (("rdi",2),("rsi",0)):
            for lane in range(2):
                span.append(("movups",f"xmmword ptr "+address(base,block+lane*16)+f", xmm{reg+lane}"))
        idx = ins.index(span[0])
        require(ins[idx:idx+8]==span,"two-way vector exchange")
        sites.append(ops[idx].address)
    scalar = []
    for size,index,regs in (("qword"," + rcx*8",("r8","r9","r9","r8")),
                            ("dword","",("eax","ecx","ecx","eax")),
                            ("word"," + rax",("ecx","r8d","r8w","cx")),
                            ("byte"," + rax",("ecx","edx","dl","cl"))):
        load = "movzx" if size in ("word","byte") else "mov"
        x,y = [f"{size} ptr [{base}{index}]" for base in ("rdi","rsi")]
        span = [(load,f"{regs[0]}, {x}"),(load,f"{regs[1]}, {y}"),
                ("mov",f"{x}, {regs[2]}"),("mov",f"{y}, {regs[3]}")]
        idx = ins.index(span[0])
        require(ins[idx:idx+4]==span,"word and tail exchanges")
        scalar.append(ops[idx].address)
    return dict(vectors=sites,scalar=scalar)


def aligned_swaps(p,args,compiled):
    # Local section order matters when ThinLTO specializes the same symbol
    # differently in different code generation units.
    name = "_RNvNtCsgEmfK2I1SDS_4core3ptr25swap_nonoverlapping_bytes"
    symbol = next(t.name for obj,t,raw,refs in compiled.values() if len(raw)==654)
    pairs = []
    for path in sorted(args.deps.glob("thinlto_w3_alloy25-*.revm_*.rcgu.o")):
        table,_ = T["objects"]([path])
        if symbol not in table:
            continue
        obj,t = table[symbol]
        body = obj.get_section(t["st_shndx"]).data()
        if digest(body) not in compiled:
            continue
        ref, = [s for j,k,a,s in fields(obj,t) if j==388 and k==4]
        sec = obj.get_section(ref["st_shndx"])
        require(sec.name==".text."+name and sec["sh_addralign"]==16 and
                all(not (obj.get_section(i)["sh_flags"]&4) for i in range(t["st_shndx"]+1,ref["st_shndx"])),
                "local swap is the next executable section")
        pairs.append(dict(unit=path.name.split(".")[1].split("-")[0],length=len(sec.data()),sha256=digest(sec.data())))
    require({x["length"] for x in pairs}>={191,271},"two local swap lengths with identical caller")
    registered = {x["start"]:x for x in json.loads(args.registry.read_bytes())["windows"] if x["label"].endswith(name)}
    aligned = {}
    for v in sorted(p.rows):
        if p.frames[v]-v!=654:
            continue
        q = (p.frames[v]+15)&-16
        require(q in p.frames and q not in p.rows,"disjoint next FDE")
        outside = read(p.text,q,p.frames[q]-q)
        proof = dict(va=q,length=len(outside),sha256=digest(outside))
        if q in registered:
            row = registered[q]
            require(p.frames[q]==row["end"] and proof["sha256"]==row["target_body_sha256"]==row["source"]["body_sha256"],
                    "previous raw-equal swap symbol")
            proof["registry"] = row["id"]
        else:
            proof["observations"] = swap_blocks(outside,q)
        aligned[v] = proof
    require(len(aligned)==4 and sum("registry" in p for p in aligned.values())==3,"one outside exchange witness")
    return aligned,pairs


def compare(args):
    p = S["Placement"](args.deps)
    compiled,originals = sources(p,args)
    native = imports(p)
    slot,storage = H["seed"](p)
    outside = panic(p,compiled)
    proofs = helpers(p,compiled,storage)
    previous = (H["PACKET"]/"partial-comparison.json").read_bytes()
    require(digest(previous)==PREVIOUS,"earlier two failed reserve calls")
    old = json.loads(previous)["rejected"]
    aligned,local = aligned_swaps(p,args,compiled)
    controls,predicted = [],{}
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j,k,a,s = ref
            options = []
            if s.name==storage["static"]:
                dst,role,why = slot,"seed",storage["storage"]
            elif len(body)==603 and k==2:
                dst,aliases = H["shuffle"](p,obj,ref,body)
                role,why,options = "vector",aliases["value"],aliases["options"]
            elif len(body)==603 and k==9:
                x,y,hits = p.function(obj,s)
                addr, = hits
                require("reserve_rehash" in s.name and y["st_size"]==1094 and addr not in p.rows,"revm database reserve")
                dst,role,why = p.slot_for(addr),"reserve",addr
                options = [r["destination"] for r in old if r["id"]==row["id"] and r["offset"]==j]
                require(len(options)==1 and dst not in options,"different compiler callee")
            elif (k==4 and s.name!="_Unwind_Resume") or (len(body),j)==(1066,139):
                x,y,hits = p.function(obj,s)
                n = y["st_size"]
                require(sorted(hits)==proofs["options"][n],"complete options")
                if n in (171,124):
                    chosen = min(proofs["closures"],key=lambda pair:abs(pair[0]-v))[int(n==171)]
                elif n in (182,81):
                    chosen = min(proofs["pairs"],key=lambda pair:abs(pair[0]-v))[int(n==81)]
                else:
                    chosen = min(hits,key=lambda q:abs(q-v))
                require(chosen in hits,"same source FDE family")
                dst,role,why,options = chosen,"helper",n,hits
            elif k==2:
                x,y = p.resolve(obj,s)
                if x.get_section(y["st_shndx"]).name.startswith(".data.rel.ro"):
                    dst,role,why = outside["descriptor"],"location",outside["path"]
                else:
                    value,options = p.literal(x,y)
                    if value==R["OVERFLOW"]:
                        dst,role,why = outside["literal"],"overflow",outside["descriptor"]
                    else:
                        require(value==b"\x80"*16,"control vector")
                        dst, = options
                        role,why = "literal",value.hex()
            else:
                links.append(R["static_link"](p,obj,ref,{}))
                continue
            links.append(F["field"](ref,role,dst,why))
            controls.extend((v,links[-1],q) for q in options if q!=dst)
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
    inputs = dict(baseline_sha256=Z["REGISTRY"],wave4=W4_RECORDS,source_archive=W4_CODE,lock=LOCK,
                  manifest=MANIFEST,representatives=originals,storage=storage,vector=aliases,controls=negatives,
                  prior_rejections=old,helpers=proofs,native=native,panic=outside)
    initial = Z["X"]["score"](p,compiled,predicted,[],inputs)
    failed = json.loads(initial["partial-comparison.json"])["rejected"]
    require(len(failed)==3 and all(f["offset"]==388 for f in failed),"preserve 191-byte specialization failures")
    for v,proof in aligned.items():
        proposals,_ = predicted[v]
        field, = [f for f in proposals if f["offset"]==388]
        field.update(destination=proof["va"],role="aligned swap",support=proof["length"])
        predicted[v] = proposals,[]
    inputs.update(swap_placements=aligned,source_pairs=local)
    result = Z["X"]["score"](p,compiled,predicted,failed,inputs)
    require(all(c["rejected"] for c in negatives) and len(negatives)==160 and
            len(json.loads(result["linked-comparison.json"])["records"])==11 and
            json.loads(result["partial-comparison.json"])["all_fields"]==dict(placed=85,relocations=85,unresolved=0),
            "complete cohort and negative controls")
    for ext in ("code.bin","comparison.json"):
        result["initial-partial-"+ext] = initial["partial-"+ext]
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
