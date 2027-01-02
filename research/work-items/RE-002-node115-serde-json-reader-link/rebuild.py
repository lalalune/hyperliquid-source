"""Resolve eight JSON reader bodies through independent slice-error ABI and table evidence."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone

PACKET = Path(__file__).resolve().parent
Y = runpy.run_path(str(PACKET.parent/"RE-002-node115-serde-json-helper-link/rebuild.py"))
X,H,S,T,digest,fields,require,read = (Y[k] for k in ("X","H","S","T","digest","fields","require","read"))
VENDOR = PACKET.parent/"RE-002-node115-vendor-overflow-census"
REGISTRY = "2b9b2645b6859052bb484f4dfb96f2c3a6c7ab85cdf04fe23b6c6e376cb17465"
LOCK = "415ef7702c4cfac83d001a40bbcf4688bd214d523e3ba3e8db22df037bb149ce"
CENSUS = "2efba3065019b95e3dcea353d1312c2bd3daaea58cd527f6ee199dcd6f0cbd50"
LINKED = "1172e3a2f79ac303a1cc6d5c77bd87a5051799d04417584c638bb58cde78eaa0"
PARTIAL = "a42b7ec9e012c91665024851b83c0c8958e59a5a1e05096289b044d913afd9cc"


def library(deps,crate):
    archive, = list(sorted(deps.glob("lib"+crate+"-*.rlib")))
    with tempfile.TemporaryDirectory() as td:
        subprocess.run(["ar","x",str(archive.resolve())],cwd=td,check=True)
        return T["objects"](list(sorted(Path(td).glob("*.rcgu.o"))))[0]


def sources(p,args):
    baseline = args.registry.read_bytes()
    records = (VENDOR/"census.json").read_bytes()
    prior = (Y["PACKET"]/"partial-comparison.json").read_bytes()
    require(digest(baseline)==REGISTRY and digest(records)==CENSUS and digest(prior)==PARTIAL,"previous evidence")
    require(digest((VENDOR/"extra/Cargo.lock").read_bytes())==LOCK and
            digest((PACKET.parent/Y["HARNESS"]/"Cargo.lock").read_bytes())==Y["LOCK"],"locked builds")
    reg = {w["start"]:w for w in json.loads(baseline)["windows"]}
    previous = {w["id"]:w for w in json.loads(prior)["records"]}
    waves = [f for f in sorted(args.enc.glob("w7_serde_json_rmp_exact-*.rcgu.o"))
             if f.name.split(".")[1].startswith(("serde_json","core","std-","alloc","w7_serde_json_rmp_exact"))
             and f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](waves)
    members = library(args.deps,"serde_json")
    p.symbols.update(members)
    p.symbols.update(library(args.deps,"memchr"))
    support = {}
    for name,(o,t) in members.items():
        if "serde_json" in name and t["st_info"]["type"]=="STT_FUNC":
            raw = o.get_section(t["st_shndx"]).data()
            support[digest(raw)] = o,t,raw
    p.rows,compiled,already = {},{},{}
    for w in json.loads(records)["records"]:
        if w["crate"]!="serde_json" or "serde_json4read" not in w["symbol"] and "serde_json..read.." not in w["symbol"]:
            continue
        v = w["start"]
        r = reg[v]
        key = w["source_body_sha256"]
        obj,t,raw = support[key]
        require(p.frames[v]==r["end"]==w["end"]==v+len(raw) and t["st_size"]==len(raw) and not t["st_value"],
                "compiler section and FDE")
        require(r["source"]["body_sha256"]==key!=r["target_body_sha256"]==w["target_body_sha256"],
                "differing registered body")
        refs = fields(obj,t)
        expect = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
        require([(j,k,a,4) for j,k,a,s in refs]==expect and all(raw[j:j+4]==bytes(4) for j,k,a,s in refs),
                "unresolved fields")
        if r["id"] in previous:
            old = previous[r["id"]]
            require(old["unlinked_sha256"]==key,"earlier partial")
            already[r["id"]] = old["after_raw_equal_bytes"]
        p.rows[v] = dict(r,alternate_id=r["id"])
        compiled[key] = obj,t,raw,refs
    require(len(compiled)==len(p.rows)==8 and len(already)==4,"reader denominator")
    return compiled,already


def shape(instructions,index):
    """Read return storage directly after the Syntax reference, ignoring register allocation."""
    ins = instructions[index]
    if ins.mnemonic=="jmp":
        return "tail"
    store,tag = instructions[index+1:index+3]
    memory = capstone.x86.X86_OP_MEM
    require(ins.mnemonic=="call" and store.mnemonic==tag.mnemonic=="mov" and
            store.operands[0].type==tag.operands[0].type==memory,"error return stores")
    a,b = store.operands[0],tag.operands[0]
    require(a.size==8 and a.mem.disp==8 and store.reg_name(store.operands[1].reg)=="rax" and
            a.mem.base==b.mem.base and not b.mem.disp and not b.mem.index and not a.mem.index and
            tag.operands[1].type==capstone.x86.X86_OP_IMM,"error result pointer and discriminant")
    return f"{8*b.size}-bit {tag.operands[1].imm}"


def errors(p,evidence):
    pos,slot = evidence["position"],evidence["syntax_slot"]
    linked = (Y["PACKET"]/"linked-comparison.json").read_bytes()
    code = (Y["PACKET"]/"linked-code.bin").read_bytes()
    require(digest(linked)==LINKED,"placed syntax report")
    syntax, = [r for r in json.loads(linked)["records"] if "5Error6syntax17h" in r["symbol"]]
    start = p.got[slot]
    blob = code[syntax["offset"]:syntax["offset"]+syntax["length"]]
    require(start not in p.rows and syntax["id"].endswith(f"-{start:x}") and digest(blob)==syntax["linked_sha256"]
            and blob==read(p.text,start,len(blob)),"complete syntax body")
    valid_drops = {r["drop_code"] for r in evidence["wrappers"]}
    pos_refs = p.calls[pos]
    wrappers = {}
    for site in pos_refs:
        v = p.ordered[bisect_right(p.ordered,site)-1]
        if v in p.rows or site+5>p.frames[v]:
            continue
        edges = Y["edges"](p,v)
        if len(edges)!=5 or edges[0]!=("call",pos) or edges[1] not in (("jmp",slot),("call",slot)):
            continue
        if (edges[2][0]!="call" or edges[2][1] not in valid_drops or
                edges[3:]!=[("call",p.imports["_Unwind_Resume"]),("call",evidence["cleanup_slot"])]):
            continue
        ins = list(p.decoder.disasm(read(p.text,v,p.frames[v]-v),v))
        i, = [i for i,x in enumerate(ins) if x.mnemonic=="call" and x.address==site and x.size==5]
        # Distinguish a plain SliceRead from Deserializer<SliceRead>, which embeds
        # the same three fields after the scratch vector.
        reads = [x.operands[1].mem.disp for x in ins[:i] if x.mnemonic=="mov" and
                 x.operands[1].type==capstone.x86.X86_OP_MEM]
        if sorted(reads)!=[0,8,16]:
            continue
        branch, = [j for j,x in enumerate(ins) if x.mnemonic in ("call","jmp") and j>i and
                   x.size==6 and x.address+6+struct.unpack("<i",x.bytes[-4:])[0]==slot]
        role = shape(ins,branch)
        require(role not in wrappers,"unique receiver and return layout")
        wrappers[role] = dict(address=v,length=p.frames[v]-v,drop=edges[2][1])
    p.errors = {}
    for name,(o,t) in p.symbols.items():
        if not name.startswith("_ZN10serde_json4read5error17h") or not o.filename.startswith("serde_json-"):
            continue
        raw = o.get_section(t["st_shndx"]).data()
        ins = list(p.decoder.disasm(raw,0))
        j, = [j for j,k,a,s in fields(o,t) if k==9 and "5Error6syntax17h" in s.name]
        index, = [i for i,x in enumerate(ins) if x.address+2==j and x.size==6]
        role = shape(ins,index)
        require(role in wrappers and role not in p.errors.values(),"single source result class")
        wrappers[role].update(unlinked_sha256=digest(raw),unlinked_length=len(raw),symbol=name)
        p.errors[name] = role
    require(len(p.errors)==len(wrappers)==5,"all five reader result forms")
    return dict(position=pos,syntax=slot,wrappers=wrappers,locations=evidence["locations"])


def memchr_slot(p):
    (obj,fn), = [(o,t) for name,(o,t) in p.symbols.items() if name.startswith("_ZN6memchr") and
                 "11memchr2_raw2FN17h" in name and o.filename.startswith("memchr-")]
    (off,kind,a,s), = fields(obj,fn)
    require((off,kind,a)==(0,1,0) and "11memchr2_raw6detect17h" in s.name,"memchr2 initializer")
    _,_,hits = p.function(obj,s)
    target, = hits
    storage, = [k for k,v in p.slots.items() if v==target]
    return dict(detector=target,storage=storage,slot=p.slot_for(storage))


def identify(p,obj,fn,k,s):
    if s.name in p.imports:
        return "import",s.name,[p.imports[s.name]]
    own,t = p.resolve(obj,s)
    sec = own.get_section(t["st_shndx"])
    name = sec.name.removeprefix(".text.").removeprefix("unlikely.")
    if k==2 and name.startswith(".data.rel.ro"):
        path,line,col = S["R"]["source_location"](own,t)
        require(path.endswith(b"/serde_json-1.0.140/src/read.rs"),"source location")
        return "address",f"read.rs:{line}:{col}",p.locations[b"read.rs",line,col]
    if k==2 and name.startswith(".rodata.") and fields(own,t):
        role,_,opts = H["identify"](p,obj,fn,k,s)
        require(role=="switch" and len(opts)==84,"compiled JSON escape switch")
        return "switch","escape",opts
    if k==4 and name.startswith("_ZN10serde_json4read5error17h"):
        return "error",name,[]
    if k==9 and "11memchr2_raw2FN17h" in s.name:
        return "memchr2",s.name,[p.memchr["slot"]]
    role,name,opts = Y["helper"](p,obj,k,s)
    require(opts and role in ("got","branch","address"),"unexpected reader reference "+name)
    return role,name,opts


def location_run(p,compiled):
    # Find the longest suffix of consecutive 24-byte descriptors, anchored
    # by their complete source path suffix, line, column and dynamic pointer.
    by_member = defaultdict(set)
    for obj,t,raw,refs in compiled.values():
        for j,k,a,s in refs:
            if k==2:
                owner,r = p.resolve(obj,s)
                if owner.get_section(r["st_shndx"]).name.startswith(".data.rel.ro"):
                    by_member[owner].add(r["st_shndx"])
    (owner,indices), = by_member.items()
    suffix = []
    for i in range(max(indices),min(indices)-1,-2):
        path,line,col = S["R"]["source_location"](owner,{"st_shndx":i})
        require(path.endswith(b"/serde_json-1.0.140/src/read.rs"),"reader path")
        positions = p.locations[b"read.rs",line,col]
        if suffix:
            options = {v for v in options if v-24*len(suffix) in positions}
            if not options:
                break
        else:
            options = set(positions)
        suffix.append((line,col,tuple(options)))
    require(len(suffix)>=6 and len(suffix[0][2])>1 and suffix[0][:2]==(570,9),"shared reader suffix")
    end, = suffix[-1][2]
    require(len({p.slots[end-24*i] for i in range(len(suffix))})==1,"same filename in every descriptor")
    return [dict(address=end-24*i,line=line,column=col) for i,(line,col,opts) in enumerate(suffix)]


def compare(args):
    p = S["Placement"](args.enc)
    compiled,already = sources(p,args)
    p.locations = X["locations"](p)
    p.ordered = sorted(p.frames)
    p.got_options = {}
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.decoder.detail = True
    p.checked = {}
    p.memchr = memchr_slot(p)
    evidence = Y["error_anchors"](p)
    calls = {evidence["position"]}
    requests,roles = {},{}
    for v,r in sorted(p.rows.items()):
        obj,t,raw,refs = compiled[r["source"]["body_sha256"]]
        roles[v] = [(j,k,a,*identify(p,obj,t,k,s)) for j,k,a,s in refs]
        for j,k,a,role,name,opts in roles[v]:
            if role=="branch":
                calls.update(opts)
            elif role=="switch":
                require(v not in requests and all(0<=x<len(raw) for x in opts),"switch bounds")
                requests[v] = opts
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,calls)
    error = errors(p,evidence)
    require(len(requests)==2,"two switches")
    tables = H["switches"](p,requests)
    predicted,table_info,old = {},[],[]
    run = location_run(p,compiled)
    blob = bytearray()
    for v,refs in roles.items():
        proposed = []
        for j,k,a,role,name,opts in refs:
            site = None
            if role=="error":
                layout = p.errors[name]
                address = error["wrappers"][layout]["address"]
            elif role=="switch":
                address = tables[v]
                raw = struct.pack("<84i",*(v+x-address for x in opts))
                require(raw==p.ro[address-p.base:address-p.base+len(raw)],"unmasked switch")
                table_info.append(dict(address=address,offset=len(blob),length=len(raw),
                                       sha256=digest(raw),id=p.rows[v]["id"]))
                blob.extend(raw)
            else:
                address,site = H["destination"](p,v,role,opts)
                require(address is not None,"independent placement "+name)
            if name=="read.rs:570:9":
                old.append(dict(id=p.rows[v]["id"],offset=j,name=name,destination=address,support=site,
                                predicted=struct.pack("<i",address+a-j-v).hex()))
                site = None
                address = run[0]["address"]
                require(address in opts,"descriptor run")
            field = dict(offset=j,kind=k,addend=a,role=role,name=name,destination=address,
                         basis="trial" if site is not None else "direct")
            if site is not None:
                field["support"] = site
            if role=="error":
                field["result"] = layout
            proposed.append(field)
        predicted[v] = proposed,[]
    for v,r in p.rows.items():
        raw = compiled[r["source"]["body_sha256"]][2]
        r["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
    by_id = {r["id"]:v for v,r in p.rows.items()}
    for f in old:
        require(bytes.fromhex(f["predicted"])!=read(p.text,by_id[f["id"]]+f["offset"],4),"negative nearest location")
    inputs = dict(location_run=run,baseline_sha256=REGISTRY,lock=LOCK,aux_lock=Y["LOCK"],census_sha256=CENSUS,
                  reader_errors=error,memchr2=p.memchr,tables=table_info,earlier_equal_bytes=already,
                  syntax_report=LINKED,previous_partial=PARTIAL)
    output = X["score"](p,compiled,predicted,old,inputs)
    output["linked-tables.bin"] = bytes(blob)
    return output


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("registry","enc","deps"):
        parser.add_argument(item,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
