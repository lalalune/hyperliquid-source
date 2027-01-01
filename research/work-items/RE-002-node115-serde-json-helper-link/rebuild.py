"""Link serde_json helper windows independently of the wave 20 B monomorphizations."""
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
SHARED = PACKET.parent/"RE-002-node115-serde-json-shared-link"
X = runpy.run_path(str(SHARED/"rebuild.py"))
H,S,T,digest,fields,read,require = (X[n] for n in ("H","S","T","digest","fields","read","require"))
HARNESS = "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact"
LOCK = "730bd454d76ed4b2447f0951ec37d7aca44f74fdb5926d12f19017b68ef57b1a"
PREVIOUS = {"linked":"a8769f9a21cc48ac381b7c4c3df52ead2d2b6ce791191c0cde36f2f28f92ba6c",
            "partial":"133d1779f4867c85c2067bfa089e7b9b73d3d720609b4fbb5c7927f91c62df47"}


def cohort(p,args):
    baseline = args.registry.read_bytes()
    require(digest(baseline)==X["REGISTRY"] and digest((PACKET.parent/HARNESS/"Cargo.lock").read_bytes())==LOCK,
            "registry and locked harness")
    reg = {w["start"]:w for w in json.loads(baseline)["windows"]}
    exclude = set()
    for mode,sha in PREVIOUS.items():
        report = (SHARED/(mode+"-comparison.json")).read_bytes()
        require(digest(report)==sha,"wave 20 B "+mode)
        exclude.update(r["id"] for r in json.loads(report)["records"])
    require(len(exclude)==1278,"earlier cohort")
    files = [f for f in sorted(args.deps.glob("w7_serde_json_rmp_exact-*.rcgu.o")) if
             f.name.split(".")[1].startswith(("w7_serde_json_rmp_exact","serde_json","serde_core",
                                               "std-","core","alloc","itoa","ryu"))
             and f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](files)
    candidates = {}
    for v,w in reg.items():
        key = w["source"]["body_sha256"]
        if (w["label"].startswith("serde_json ") and w["id"] not in exclude and
                key!=w["target_body_sha256"]):
            candidates.setdefault(key,[]).append(v)
    sources,p.rows = {},{}
    for name,(obj,t) in sorted(p.symbols.items()):
        if "serde_json" not in name or "w7_serde_json_rmp_exact" in name or t["st_info"]["type"]!="STT_FUNC":
            continue
        raw = obj.get_section(t["st_shndx"]).data()
        key = digest(raw)
        if key not in candidates or key in sources:
            continue
        require(t["st_size"]==len(raw) and t["st_value"]==0,"whole section")
        _,_,hits = p.function(obj,t)
        refs = fields(obj,t)
        for v in candidates[key]:
            r = reg[v]
            require(v in hits and p.frames[v]==r["end"]==v+len(raw),"complete helper FDE")
            p.rows[v] = dict(r,alternate_id=r["id"])
        sources[key] = obj,t,raw,refs
    print(len(sources),"source templates",len(p.rows),"registered differing windows")
    # The two 19-byte allocation error wrappers have the same non-relocation
    # bytes. Use the earlier complete, caller-independent dispatch proof.
    prior, = [v for v,r in reg.items() if r["label"]=="alloc::alloc::handle_alloc_error"]
    w = reg[prior]
    require(w["target_body_sha256"]==w["source"]["body_sha256"]==digest(read(p.text,prior,19)) and
            p.frames[prior]-prior==19,"placed allocation error wrapper")
    p.alloc_error = prior
    p.reader_support = read_support(p,args.cache,reg)
    return sources


def read_support(p,cache,reg):
    from io import BytesIO
    import tarfile
    documents = []
    for version in ("140","154"):
        crate = f"serde_json-1.0.{version}"
        blob = next(sorted(cache.glob("*/"+crate+".crate"))).read_bytes()
        require(digest(blob)==X["CRATES"][version],"archived reader source")
        with tarfile.open(fileobj=BytesIO(blob),mode="r:gz") as archive:
            documents.append(archive.extractfile(crate+"/src/read.rs").read().splitlines())
    old,new = documents
    for a,b,n in ((421,448,10),(580,607,1),(743,778,4)):
        require(old[a-1:a+n-1]==new[b-1:b+n-1],"matching reader hunk")
    # Bind two upstream Read implementations through their earlier independently
    # compiled whole sections and unique dynamic GOT entries.
    packet = PACKET.parent/"RE-002-node115-vendor-overflow-census"
    earlier = (packet/"census.json").read_bytes()
    require(digest(earlier)=="2efba3065019b95e3dcea353d1312c2bd3daaea58cd527f6ee199dcd6f0cbd50",
            "overflow census")
    bodies = (packet/"bodies.bin").read_bytes()
    p.methods = {}
    for w in json.loads(earlier)["records"]:
        if w["crate"]!="serde_json" or not any(tag in w["symbol"] for tag in ("9parse_str17h","10ignore_str17h")):
            continue
        v = w["start"]
        r = reg[v]
        require(v not in p.rows and w["end"]==p.frames[v]==r["end"],"support outside caller FDEs")
        offset = r["source"]["offset"]
        raw = bodies[offset:offset+p.frames[v]-v]
        require(digest(raw)==w["source_body_sha256"]==r["source"]["body_sha256"],"reader support section")
        native = bytearray(read(p.text,v,len(raw)))
        require(digest(native)==r["target_body_sha256"]==w["target_body_sha256"],"reader support target")
        for f in w["relocations"]:
            j = f["offset"]
            require(f["width"]==4 and raw[j:j+4]==bytes(4),"reader support field")
            native[j:j+4] = bytes(4)
        require(native==raw,"reader method outside its own relocations")
        stem = w["symbol"].split("17h")[0]
        require(stem not in p.methods,"unique reader class")
        p.methods[stem] = dict(address=v,slot=p.slot_for(v),id=r["id"],source_sha256=digest(raw))
    return p.methods


def edges(p,v):
    require(v not in p.rows,"outside support")
    decoded = list(p.decoder.disasm(read(p.text,v,p.frames[v]-v),v))
    if not decoded or decoded[-1].address+decoded[-1].size!=p.frames[v]:
        return []
    edges = []
    for i in decoded:
        if "[rip" in i.op_str or i.mnemonic in ("call","jmp"):
            a = i.address+i.size+struct.unpack("<i",i.bytes[-4:])[0] if i.size>=5 else 0
            edges.append((i.mnemonic,a))
    return edges


def error_anchors(p):
    from bisect import bisect_right
    names = defaultdict(set)
    for name,(o,s) in p.symbols.items():
        for tag in ("5Error6syntax17h","drop_in_place$LT$serde_json..error..ErrorCode$GT$","16panic_in_cleanup","24panic_const_add_overflow",
                    "24panic_const_sub_overflow","16slice_index_fail"):
            if tag not in name:
                continue
            try:
                _,_,hits = p.function(o,s)
            except ValueError:
                continue
            names[tag].update(hits)
    def slot(tag):
        choices = [k for k,v in p.got.items() if v in names[tag]]
        if "sub_overflow" in tag:
            for name,(o,s) in p.symbols.items():
                if tag in name and s["st_info"]["type"]=="STT_FUNC":
                    return H["G"]["core_slot"](p,o,s)
        x, = choices
        return x
    syntax = slot("5Error6syntax17h")
    cleanup = slot("16panic_in_cleanup")
    add = slot("24panic_const_add_overflow")
    sub = slot("24panic_const_sub_overflow")
    def location(line,col):
        x, = p.locations[b"read.rs",line,col]
        return x
    locs = [location(l,c) for l,c in ((427,61),(422,69),(427,19),(428,21))]
    code = bytearray(p.text.data())
    bias = p.text["sh_addr"]
    for v,r in p.rows.items():
        code[v-bias:r["end"]-bias] = bytes(r["end"]-v)
    syntax_candidates = set()
    i = -1
    while (i:=code.find(b"\xff\x25",i+1))>=0 and i+6<=len(code):
        if bias+i+6+struct.unpack_from("<i",code,i+2)[0]==syntax:
            owner = p.ordered[bisect_right(p.ordered,bias+i)-1]
            if owner not in p.rows and bias+i+6<=p.frames[owner]:
                syntax_candidates.add(owner)
    position = set()
    wrappers = {}
    for v in sorted(syntax_candidates):
        tags = edges(p,v)
        if len(tags) not in (5,7) or tags[0][0]!="call" or tags[1]!=("jmp",syntax):
            continue
        if tags[-2:]!=[("call",p.imports["_Unwind_Resume"]),("call",cleanup)]:
            continue
        if tags[-3][0]!="call" or tags[-3][1] not in names["drop_in_place$LT$serde_json..error..ErrorCode$GT$"]:
            continue
        if len(tags)==7 and tags[2:4]!=[("lea",location(580,59)),("call",add)]:
            continue
        at = tags[0][1]
        if at not in p.frames or at in p.rows:
            continue
        refs = edges(p,at)
        if [a for m,a in refs if m=="lea"]!=locs or refs[-4:]!=[
                    ("lea",locs[2]),("call",add),("lea",locs[3]),("call",sub)]:
            continue
        if [m for m,a in refs]!=["mov","call","lea","call","mov","call","lea","call","lea","call","lea","call"]:
            continue
        if refs[1][1] or refs[5][1] or refs[3][1]!=refs[7][1]:
            continue
        position.add(at)
        wrappers[v] = dict(address=v,length=p.frames[v]-v,drop_code=tags[-3][1],
                           role="peek_error" if len(tags)==7 else "error")
    pos, = position
    p.errors = {kind:[v for v,w in wrappers.items() if w["role"]==kind] for kind in ("peek_error","error")}
    require(all(p.errors.values()),"reader helper classes")
    return dict(position=pos,locations=locs,syntax_slot=syntax,add_slot=add,sub_slot=sub,
                wrappers=list(wrappers.values()),cleanup_slot=cleanup)


def helper(p,obj,k,s):
    if s.name in p.imports:
        return "import",s.name,[p.imports[s.name]]
    if not isinstance(s["st_shndx"],int) and s.name not in p.symbols:
        return "open","external",[]
    owner,t = p.resolve(obj,s)
    sec = owner.get_section(t["st_shndx"])
    if k==9 and "18handle_alloc_error" in sec.name:
        _,fn,hits = p.function(owner,t)
        require(p.alloc_error in hits,"compatible allocation helper")
        return "got",T["report_name"](fn.name),[p.slot_for(p.alloc_error)]
    if k==9 and sec.name.startswith(".rodata") and not fields(owner,t):
        try:
            value,opts = p.literal(owner,t)
        except ValueError:
            return "open","literal",[]
        slots = [slot for slot,w in p.got.items() if w in opts]
        if len(slots)==1:
            return "got","literal "+digest(value),slots
        return "open","literal aliases",[]
    if k==9 and "panic_const_mul_overflow" in sec.name:
        _,fn,hits = p.function(owner,t)
        j,_,a,ref = next(f for f in fields(owner,fn) if f[1]==2)
        value,opts = p.literal(*p.resolve(owner,ref))
        require(value==b"attempt to multiply with overflow" and len(opts)==1,"multiplication message")
        v, = [v for v in hits if v not in p.rows and v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0] in opts]
        return "got",T["report_name"](fn.name),[p.slot_for(v)]
    role,name,opts = X["identify"](p,obj,k,s)
    if role=="open" and name=="function":
        label = sec.name.removeprefix(".text.").removeprefix("unlikely.").split("17h")[0]
        if k==9 and label in p.methods:
            return "reader",label,[p.methods[label]["slot"]]
        if k==4 and "serde_json2de21Deserializer" in label:
            for key in ("peek_error","error"):
                if label.endswith("$GT$"+str(len(key))+key):
                    return "wrapper",key,p.errors[key]
    if k==2 and sec.name.startswith(".data.rel.ro") and sec["sh_size"]==32:
        try:
            options,methods = p.vtables(owner,t)
        except (ValueError,KeyError):
            return role,name,opts
        obj,method,hits = methods[24]
        refs = fields(obj,method)
        if "serde_core..de..Expected$GT$3fmt" not in method.name or len(refs)!=1 or refs[0][1]!=2:
            return role,name,opts
        j,_,a,r = refs[0]
        try:
            value,addresses = p.literal(*p.resolve(obj,r))
        except (ValueError,KeyError):
            return role,name,opts
        matches = [v for v in hits if v not in p.rows and
                   v+j-a+struct.unpack("<i",read(p.text,v+j,4))[0] in addresses]
        tables = [x for x in options if p.slots[x+24] in matches]
        if tables:
            return "address","Expected::fmt "+digest(value),tables
    if name=="read.rs:778:29":
        return "address","read.rs:743:29",p.locations[b"read.rs",743,29]
    return role,name,opts


def proposals(p,sources):
    cache = {}
    calls = set()
    p.got_options = {}
    p.locations = X["locations"](p)
    p.ordered = sorted(p.frames)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.anchors = error_anchors(p)
    for key,(obj,sym,raw,refs) in sources.items():
        cache[key] = [(j,k,a,*helper(p,obj,k,s)) for j,k,a,s in refs]
        for j,k,a,role,name,opts in cache[key]:
            if role in ("branch","wrapper"):
                calls.update(opts)
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,calls)
    p.ordered = sorted(p.frames)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.checked = {}
    predicted,old = {},[]
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        accepted,unknown = [],[]
        for j,k,a,role,name,opts in cache[key]:
            if not opts:
                unknown.append((j,name))
                continue
            addr,site = H["destination"](p,v,role,opts)
            local = False
            if role=="wrapper" or (role=="branch" and "serde_json2de21Deserializer" in name and len(opts)>1):
                nearest = min(opts,key=lambda w:abs(w-v))
                if abs(nearest-v)<65536:
                    if addr is not None and addr!=nearest:
                        old.append(dict(id=row["id"],offset=j,destination=addr,support=site,name=name,
                                        predicted=struct.pack("<i",addr+a-j-v).hex()))
                    addr,site,local = nearest,None,True
            if addr is None:
                unknown.append((j,"no outside reference"))
                continue
            trial = local or name.startswith("Expected::fmt ") or role in ("reader","wrapper") or site is not None or name in ("read.rs:570:9","read.rs:743:29")
            field = dict(offset=j,kind=k,addend=a,role=role,name=name,destination=addr,
                         basis="trial" if trial else "direct")
            if site is not None:
                field.update(support=site)
            if local:
                field["selection"] = "nearest qualified FDE within 64 KiB"
            accepted.append(field)
        index = {f["offset"]:f for f in accepted}
        for field in accepted:
            j = field["offset"]
            if not field["name"].startswith("unreachable ") or j+7 not in index:
                continue
            other = index[j+7]
            if not other["name"].startswith("ser.rs:") or "support" not in other:
                continue
            site = other["support"]-7
            addr = site+7+struct.unpack("<i",read(p.text,site+3,4))[0]
            opts, = [opts for o,k,a,role,name,opts in cache[key] if o==j]
            if addr in opts and site in p.labels[addr] and field["destination"]!=addr:
                from bisect import bisect_right
                first = p.ordered[bisect_right(p.ordered,site)-1]
                require(first not in p.rows and site+14<=p.frames[first],"independent pair")
                body = read(p.text,first,site+14-first)
                pair = list(p.decoder.disasm_lite(body,first))[-2:]
                require([(pc,size,op) for pc,size,op,args in pair]==[(site,7,"lea"),(site+7,7,"lea")],
                        "adjacent message and location")
                disp = field["destination"]+field["addend"]-j-v
                old.append(dict(id=row["id"],predicted=struct.pack("<i",disp).hex(),**field))
                field.update(destination=addr,support=site,paired_location=j+7)
        predicted[v] = accepted,unknown
    return predicted,old


def compare(args):
    X["reader_location"](args.cache)
    p = S["Placement"](args.deps)
    sources = cohort(p,args)
    predicted,old = proposals(p,sources)
    by_id = {r["id"]:v for v,r in p.rows.items()}
    for f in old:
        f["agreed"] = read(p.text,by_id[f["id"]]+f["offset"],4)==bytes.fromhex(f["predicted"])
    for v,r in p.rows.items():
        raw = sources[r["source"]["body_sha256"]][2]
        r["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
    inputs = dict(lock=LOCK,baseline_sha256=X["REGISTRY"],excluded_reports=PREVIOUS,reader_sources=X["CRATES"])
    inputs.update(reader_support=p.reader_support,error_anchors=p.anchors)
    return X["score"](p,sources,predicted,old,inputs)


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("registry",type=Path)
    parser.add_argument("--cache",type=Path,default=Path.home()/".cargo/registry/cache")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
