"""Independent placements for primitive and container numeric dispatch in node #115."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

PACKET = Path(__file__).resolve().parent
I = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-identifier-link/rebuild.py"))
G,S,T = (I[k] for k in ("G","S","T"))
digest,fields,read,require = (I[k] for k in ("digest","fields","read","require"))
REGISTRY = "076f6fccc3ffc982f4a21f14bed5f1eec1a8797a5aa55cce4531d10e5e503f77"
DISPLAY = bytes.fromhex("488b07488b4f08488b49184889c7ffe1")
MESSAGE = b"\x0finvalid value: \xc0\x0b, expected \xc0\x00"


def registry(path):
    raw = path.read_bytes()
    require(digest(raw)==REGISTRY,"pinned registry c1b3613e6")
    return {w["start"]:w for w in json.loads(raw)["windows"]}


def methods(p,N,deps):
    V = N["VISIT"]
    files = [f for f in sorted(deps.glob("hl_node115_rmp_*.serde_core-*.rcgu.o"))
             if "anynum" not in f.name and f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols.update(T["objects"](files)[0])
    source,names,ctors = V["load_methods"](None)
    signatures = defaultdict(dict)
    for v,(raw,refs) in source.items():
        signatures[len(raw),refs][raw] = names[v]
    for name,(obj,sym) in p.symbols.items():
        match = I["METHOD"].search(name)
        if not match or "serde_core2de7Visitor" not in name or sym["st_info"]["type"]!="STT_FUNC":
            continue
        refs = tuple((j,k,a) for j,k,a,s in fields(obj,sym))
        if [k for j,k,a in refs]!=[2,9,2,2,4]:
            continue
        raw = obj.get_section(sym["st_shndx"]).data()
        require(not sym["st_value"] and sym["st_size"]==len(raw) and all(
                a==-4 and raw[j:j+4]==bytes(4) for j,k,a in refs),"visitor candidate shape")
        signatures[len(raw),refs][raw] = match.group(1)
    return source,ctors,signatures


def label(p,vt):
    fmt = p.slots.get(vt+24)
    if fmt not in p.frames or p.frames[fmt]-fmt!=25:
        return None
    code = read(p.text,fmt,25)
    pos = code.find(b"\x48\x8d\x35")
    if pos<0 or pos+12>len(code) or code[pos+7]!=0xba:
        return None
    start = fmt+pos+7+struct.unpack_from("<i",code,pos+3)[0]-p.base
    n, = struct.unpack_from("<I",code,pos+8)
    if 0<n<=120 and 0<=start<=len(p.ro)-n:
        return p.ro[start:start+n]


def external(p,N,deps,reg):
    """These independent caller/callee inputs are never credited as new matches here."""
    verified,_,_ = I["external_methods"](p,N)
    source,ctors,signatures = methods(p,N,deps)
    got, = {t[1] for t in verified.values()}
    template = p.base+p.ro.index(N["VISIT"]["TEMPLATE"])
    result,details,reverse = {},{},defaultdict(list)
    for (size,refs),templates in signatures.items():
        for v in p.by_length[size]:
            buf = bytearray(read(p.text,v,size))
            bindings = []
            for j,k,a in refs:
                bindings.append(v+j-a+struct.unpack_from("<i",buf,j)[0])
                buf[j:j+4] = bytes(4)
            method = templates.get(bytes(buf))
            if method is None:
                continue
            vt,slot,display,msg,ctor = bindings
            if slot!=got or msg!=template or ctor not in ctors:
                continue
            require(p.slots.get(vt+24) in p.frames and p.frames.get(display)==display+16 and
                    read(p.text,display,16)==DISPLAY,"outside helper checks")
            result[v] = method,vt,slot,display,msg,ctor
            if v not in verified:
                native = read(p.text,v,size)
                prior = reg.get(v)
                if prior is not None:
                    require(prior["target_body_sha256"]==digest(native) and prior["end"]==v+size,
                            "registered visitor witness")
                details[v] = dict(address=v,length=size,id=prior["id"] if prior else None,method=method,
                                  target_body_sha256=digest(native),unlinked_sha256=digest(buf),
                                  relocations=refs,observed_destinations=bindings)
    require(source.keys()<=result.keys() and len(details)==914,"outside visitor population")
    for v,(method,vt,*_) in result.items():
        reverse[vt,method].append(v)
    return result,reverse,details


def rules(p,obj,sym,refs):
    expected = None
    actions = []
    for j,k,a,s in refs:
        if k==4:
            visitor = I["METHOD"].search(s.name)
            if visitor:
                name = "visit_"+visitor.group(1)
            else:
                require("rmp_serde..decode..Error" in s.name and "6custom" in s.name,"custom error")
                name = "custom"
        elif k==9:
            require("serde_core..de..Unexpected" in s.name,"Unexpected formatter")
            name = "Unexpected"
        else:
            require(k==2,"PC32")
            o,t = p.resolve(obj,s)
            sec = o.get_section(t["st_shndx"])
            raw = sec.data()
            if sec.name==".rodata."+sym.name:
                name = "switch"
            elif sec.name.startswith(".data.rel.ro") and len(raw)==24:
                require(G["descriptor"](p,o,t)[0]=="EOF","short read")
                name = "EOF"
            elif sec.name.startswith(".data.rel.ro") and len(raw)==32 and raw[8]==0:
                (off,kind,add,formatter), = fields(o,t)
                owner,func = p.resolve(o,formatter)
                (x,typ,delta,lit), = fields(owner,func)
                require((off,kind,add,typ,delta)==(24,1,0,2,-4),"Expected method")
                expected,_ = p.literal(*p.resolve(owner,lit))
                name = "Expected"
            elif sec.name.startswith(".text"):
                require(raw==DISPLAY,"Display thunk")
                name = "Display"
            elif sec.name==".rodata.str1.1":
                require(p.literal(o,t)[0]==MESSAGE and p.ro.count(MESSAGE)==1,"invalid value")
                name = "message"
            elif sec.name==".rodata.cst16":
                literal,locations = p.literal(o,t)
                require(len(literal)==16 and sec["sh_addralign"]==16,"SSE2 conversion constant")
                addr, = [val for val in locations if val%16==0]
                name = "constant "+literal.hex()
                expected = b"f64"
            else:
                return [],None
        actions.append((j,k,a,name,addr if name.startswith("constant ") else None))
    if actions and "visit_bool" not in {act[3] for act in actions}:
        expected = b"a boolean"
    return actions,expected


def primitive(p,v,expected,methods,reverse,tables,errors):
    # Decode integer widths from the compiled Expected literal. Equal-width
    # Rust pointer integers have the same unplaced dispatcher on this target.
    choices = {expected}
    if expected in (b"u64",b"i64"):
        choices.add(expected[:1]+b"size")
    eof,site = S["closest_reference"](p.labels,errors,v)
    G["check_lea"](p,site,eof)
    possible = [t for t in tables if tables[t] in choices and all(reverse[t,r] for r in methods)]
    require(possible,(hex(v),expected,methods,[(hex(t),tables[t]) for t in tables if tables[t] in choices]))
    vt = min(possible,key=lambda t:(abs(t-eof),t))
    # The inline Expected object can live in a different codegen unit.
    # Locate its own vtable by the same formatter and the short-read group.
    fmt = p.slots[vt+24]
    options = [slot-24 for slot,addr in p.slots.items() if addr==fmt
               and read(p.relro,slot-24,32)==read(p.relro,vt,32)]
    direct = min(options,key=lambda t:(abs(t-eof),t))
    evidence = dict(expected=tables[vt].decode(),source_type=expected.decode(),eof_reference=site,formatter=fmt)
    return vt,eof,direct,evidence


def compare(args):
    reg = registry(args.registry)
    N = runpy.run_path(str(args.numbers/"rebuild.py"))
    p,_,archive = G["load"](args.deps,args.tables)
    prior = (I["PACKET"]/"linked-comparison.json").read_bytes()
    require(digest(prior)=="7ce665cde0f13df28607f6de83c5ad2b2076ca4e6716068a4109e538a87dd452","earlier identifiers")
    pending = json.loads(prior)["unresolved"]
    sources = {v:r for v,r in I["cohort"](args,p,archive).items() if r[0]["id"] in pending}
    require(len(sources)==26,"open numeric decoders")
    p.rows = {v:r[0] for v,r in sources.items()}
    p.labels,_,_ = S["external_refs"](p.text,p.rows,set())
    visited,reverse,details = external(p,N,args.deps,reg)
    require(not visited.keys() & sources.keys(),"disjoint witnesses")
    _,_,errors = I["literals"](p,N,args.deps)
    slots = {slot:v for slot,v in p.got.items() if v in sources}
    parents = defaultdict(list)
    for v,h in N["parent_sites"](p.text.data(),p.text["sh_addr"],p.frames,set(sources),
                                 slots,{v:m[1] for v,m in visited.items()},errors):
        parents[v].append(h)
    tables = {t:label(p,t) for t,_ in reverse}
    plans,unresolved = {},{}
    for v,(row,obj,sym,raw,refs,table) in sorted(sources.items()):
        actions,expected = rules(p,obj,sym,refs)
        names = {name[6:] for _,_,_,name,_ in actions if name.startswith("visit_")}
        if not actions:
            unresolved[row["id"]] = "index descriptor without a local caller binding"
            continue
        if expected:
            vt,eof,direct,proof = primitive(p,v,expected,names,reverse,tables,errors)
        else:
            options = [h for h in parents[v] if all(reverse[h[4],n] for n in names)]
            if not options:
                unresolved[row["id"]] = "missing method in parent group"
                continue
            _,caller,site,slot,vt,eof,lea,peers,_,_,_ = min(options)
            proof = dict(caller=caller,reference=site,slot=slot,witnesses=peers,eof_reference=lea)
            direct = None
        methods = {"visit_"+n:min(reverse[vt,n],key=lambda dest:(abs(v-dest),dest)) for n in names}
        (_,got,display,_,ctor), = {visited[addr][1:] for addr in methods.values()}
        bindings = dict(EOF=eof,Expected=direct,Unexpected=got,Display=display,custom=ctor,
                        switch=table,message=p.base+p.ro.index(MESSAGE),**methods)
        proof.update(visitor=vt)
        plans[v] = actions,bindings,proof
    records = []
    output = bytearray()
    for v,(actions,bindings,proof) in plans.items():
        row,obj,sym,raw,refs,table = sources[v]
        placed,prior,control = [bytearray(raw) for _ in range(3)]
        links = []
        for j,k,a,name,addr in actions:
            require(raw[j:j+4]==bytes(4),"zero relocation")
            dst = bindings[name] if addr is None else addr
            disp = dst+a-v-j
            struct.pack_into("<i",placed,j,disp)
            struct.pack_into("<i",control,j,disp+8)
            if name=="switch":
                struct.pack_into("<i",prior,j,disp)
            links.append(dict(offset=j,kind=k,addend=a,name=name,destination=dst))
        native = read(p.text,v,len(raw))
        before = sum(a==b for a,b in zip(raw,native))
        require(row["raw_equal_bytes"]==before and placed==native and
                all(native[j:j+4]!=control[j:j+4] for j,k,a,s in refs),"independent prediction "+row["id"])
        require(reg[v]["id"]==row["id"] and reg[v]["source"]["body_sha256"]==digest(raw)
                and reg[v]["target_body_sha256"]==digest(native),"original registry")
        records.append(dict(id=row["id"],length=len(raw),offset=len(output),dependency=row["dependency"],
                            symbol=sym.name,linked_sha256=digest(placed),sha256=digest(placed),
                            target_body_sha256=digest(native),unlinked_sha256=digest(raw),before_raw_equal_bytes=before,
                            after_prior_placements=sum(a==b for a,b in zip(prior,native)),after_raw_equal_bytes=len(raw),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),fields=links,**proof))
        output.extend(placed)
    anchors = dict(target_sha256=S["TARGET"],anchors=[details[v] for v in sorted(details)])
    doc = dict(target_sha256=S["TARGET"],records=records,unresolved=unresolved)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(doc,indent=2,sort_keys=True)+"\n").encode(),
            "visitor-inputs.json":(json.dumps(anchors,sort_keys=True,separators=(",",":"))+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("registry",type=Path)
    parser.add_argument("--numbers",type=Path,default=PACKET.parent/"RE-002-node115-rmp-number-link")
    parser.add_argument("--tables",type=Path,default=G["TABLES"])
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
