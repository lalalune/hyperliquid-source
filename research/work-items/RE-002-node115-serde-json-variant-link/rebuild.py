"""Place serde_json enum-access fields without reading previous table or callee addresses."""
import argparse
from bisect import bisect_right
from collections import Counter,defaultdict
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
Y = runpy.run_path(str(PACKET.parent/"RE-002-node115-serde-json-helper-link/rebuild.py"))
X,H,S,T,digest,fields,require,read = (Y[k] for k in ("X","H","S","T","digest","fields","require","read"))
BASE = "2b9b2645b6859052bb484f4dfb96f2c3a6c7ab85cdf04fe23b6c6e376cb17465"
WAVES = {
    2:("7a0efff04c553f192a9ac8e2c58c31e35b9cf0eff7f87cdf3638d750acd83e57",{
        "w2_e0":"2d049b9cfabe39818f311116dc4587bf88fa9a7b722818ca6b1ea7a5a2bd0995",
        "w2_e1":"c34d46983dca7e8f544b40710a2b7525461d5e9e88dac2e239a02147248e1b69",
        "w2_e2":"2d0f0ac7f70a3b291bb9ed64135ecf89f7fccd2bddec65ad5ac3852e0186108c"}),
    3:("b11adc07af6842da50ca09920ef76ffce17abfab73ffe577a035432163dd20ee",{
        "harness_aliases":"64cf61e8cba9a952a00dcf2a9e47b22a44786cfcc24c354ccf57036b99d9d16a",
        "harness_main":"d79187e526d54f68a34900d1cdf0f8cf0e990c70bf8497cd9dbb389c4457c6ed",
        "harness_w2_e0":"2d049b9cfabe39818f311116dc4587bf88fa9a7b722818ca6b1ea7a5a2bd0995"})}


def cohort(p,args):
    baseline = args.registry.read_bytes()
    require(digest(baseline)==BASE,"pinned registry")
    reg = {w["start"]:w for w in json.loads(baseline)["windows"]}
    p.rows = {}
    stems,required = set(),{}
    allowed = defaultdict(set)
    for n,(sha,locks) in WAVES.items():
        folder = PACKET.parent/f"RE-002-node115-serde-monomorph-wave{n}-census"
        blob = (folder/"census.json").read_bytes()
        require(digest(blob)==sha and all(digest((folder/h/"Cargo.lock").read_bytes())==v
                   for h,v in locks.items()),"census and locks")
        for w in json.loads(blob)["records"]:
            if w["crate"]!="serde_json":
                continue
            v = w["start"]
            key = w["source_body_sha256"]
            r = reg[v]
            require(v not in p.rows and r["source"]["body_sha256"]==key!=w["target_body_sha256"]
                    and w["target_body_sha256"]==r["target_body_sha256"] and
                    p.frames[v]==r["end"]==w["end"],"previous differing FDE")
            p.rows[v] = dict(r,alternate_id=r["id"])
            stems.add(w["bin_name"])
            allowed[key].add(w["bin_name"])
            offsets = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
            require(required.setdefault(key,offsets)==offsets,"typed reference shape")
    require(len(p.rows)==231,"variant windows")
    require(digest((PACKET.parent/Y["HARNESS"]/"Cargo.lock").read_bytes())==Y["LOCK"],"runtime support")
    support = [f for f in args.enc.glob("w7_serde_json_rmp_exact-*.rcgu.o")
               if f.name.split(".")[1].startswith(("serde_json","core","std-","alloc","w7_serde_json_rmp_exact"))
               and f.read_bytes()[:4]==b"\x7fELF"]
    p.symbols,_ = T["objects"](support)
    options = defaultdict(list)
    for stem in sorted(stems):
        files = [f for f in args.deps.glob(stem+"-*.rcgu.o")
                 if f.name.split(".")[1].startswith(("hl_","serde_json","serde_core","alloc","core","std-","serde-"))
                 and f.read_bytes()[:4]==b"\x7fELF"]
        syms,_ = T["objects"](files)
        p.symbols.update(syms)
        for name,(obj,t) in sorted(syms.items()):
            if "serde_json..de.." not in name or t["st_info"]["type"]!="STT_FUNC":
                continue
            raw = obj.get_section(t["st_shndx"]).data()
            key = digest(raw)
            if key not in required or stem not in allowed[key]:
                continue
            refs = fields(obj,t)
            if [(j,k,a,4) for j,k,a,s in refs]!=required[key]:
                continue
            require(not t["st_value"] and len(raw)==t["st_size"] and
                    all(raw[j:j+4]==bytes(4) for j,k,a,s in refs),"complete compiler bytes")
            options[key].append((obj,t,raw,refs))
    require(required.keys()==options.keys(),"all source templates")
    p.reader_support = Y["read_support"](p,args.cache,reg)
    return {key:rows[0] for key,rows in options.items()},options


def context(p,loc):
    # Outside callers with the same reader location identify local reader
    # and error helper copies. Count at most one vote per outside FDE.
    voters = {p.ordered[bisect_right(p.ordered,site)-1] for site in p.labels[loc]}
    read_slots = {w["slot"] for k,w in p.methods.items() if k.endswith("9parse_str")}
    wrappers = set(p.errors["peek_error"])
    votes,examples = Counter(),defaultdict(list)
    for v in sorted(voters):
        if v in p.rows:
            continue
        edges = Y["edges"](p,v)
        if ("lea",loc) not in edges:
            continue
        choices = {a for op,a in edges if op=="call" and a in read_slots|wrappers}
        for addr in choices:
            votes[addr] += 1
            if len(examples[addr])<3:
                examples[addr].append(v)
    selected = {}
    for role,allowed in (("reader",read_slots),("wrapper",wrappers)):
        ranks = sorted([(votes[x],x) for x in allowed],reverse=True)
        if ranks[0][0]>max(sum(n for n,a in ranks[1:]),2):
            selected[role] = ranks[0][1]
    return dict(location=loc,selected=selected,votes=dict(votes),examples=dict(examples))


def source_table(p,obj,refs):
    for j,k,a,s in refs:
        if k!=2:
            continue
        own,t = p.resolve(obj,s)
        section = own.get_section(t["st_shndx"])
        if not section.name.startswith(".data.rel.ro") or section["sh_size"]%16:
            continue
        relocations = fields(own,t)
        if not relocations or relocations[0][0]!=0:
            continue
        words = section.data()
        require(len(relocations)*16==len(words),"slice strides")
        values = []
        for i,(off,kind,add,entry) in enumerate(relocations):
            require((off,kind)==(16*i,1),"literal array entry")
            ptr,n = struct.unpack_from("<QQ",words,off)
            data,literal = p.resolve(own,entry)
            sec = data.get_section(literal["st_shndx"])
            begin = literal["st_value"]+add
            value = sec.data()[begin:begin+n]
            require(ptr==0 and sec.name.startswith(".rodata") and n>0 and len(value)==n,"literal source")
            values.append(value)
        return j,tuple(values)
    return None


def vector_index(p):
    # Index every in-range dynamic pointer/length pair. No recorded caller
    # addresses, target enum proof objects or measured strings are consumed.
    index = defaultdict(list)
    lo,data = p.relro["sh_addr"],p.relro.data()
    for off,addr in p.slots.items():
        if not lo<=off<=lo+len(data)-16 or not p.base<=addr<p.base+len(p.ro):
            continue
        zero,n = struct.unpack_from("<QQ",data,off-lo)
        if zero or not 0<n<512 or addr+n>p.base+len(p.ro):
            continue
        index[p.ro[addr-p.base:addr-p.base+n]].append(off)
    return index


def tables(p,options):
    index = vector_index(p)
    matched = {}
    for key,choices in options.items():
        candidates = {source_table(p,obj,refs) for obj,t,raw,refs in choices}
        if len(candidates)!=1 or None in candidates:
            continue
        j,values = candidates.pop()
        starts = set(index[values[0]])
        for i,value in enumerate(values[1:],1):
            starts.intersection_update(pos-16*i for pos in index[value])
        if starts:
            matched[key] = j,sorted(starts),values
    return matched


def literal(p,obj,s):
    own,t = p.resolve(obj,s)
    sec = own.get_section(t["st_shndx"])
    if not sec.name.startswith(".rodata") or fields(own,t):
        return None
    size = t["st_size"] or sec["sh_entsize"] or sec["sh_size"]
    return sec.data()[t["st_value"]:t["st_value"]+size]


def select_aliases(p,sources,options,contexts):
    # The same reader must explain every measured location cluster.
    slot, = {x["selected"]["reader"] for x in contexts.values()}
    name, = [k for k,r in p.methods.items() if k.endswith("9parse_str") and r["slot"]==slot]
    selected = {}
    for key,choices in options.items():
        qualified = []
        for obj,t,raw,refs in choices:
            names = []
            for j,k,a,s in refs:
                if k!=9 or not isinstance(s["st_shndx"],int) and s.name not in p.symbols:
                    continue
                own,r = p.resolve(obj,s)
                sec = own.get_section(r["st_shndx"])
                label = sec.name.removeprefix(".text.").removeprefix("unlikely.").split("17h")[0]
                if label.endswith("9parse_str"):
                    names.append(label)
            if not names or names==[name]:
                qualified.append((obj,t,raw,refs))
        require(qualified,"source member with selected reader")
        sources[key] = qualified[0]
        selected[key] = qualified
    return name,selected


def visit_choices(p,options):
    choices = defaultdict(lambda:defaultdict(dict))
    slots = defaultdict(set)
    for key,templates in options.items():
        for obj,t,raw,refs in templates:
            for j,k,a,s in refs:
                if k not in (4,9):
                    continue
                if not isinstance(s["st_shndx"],int) and s.name not in p.symbols:
                    continue
                own,r = p.resolve(obj,s)
                sec = own.get_section(r["st_shndx"])
                label = sec.name.removeprefix(".text.").removeprefix("unlikely.").split("17h")[0]
                if k==9 and label in p.methods and label.endswith("9parse_str"):
                    slots[key].add(p.methods[label]["slot"])
                if k!=4 or not label.endswith("Visitor$GT$9visit_str"):
                    continue
                try:
                    _,visitor,hits = p.function(own,r)
                except ValueError:
                    continue
                for v in hits:
                    if v not in p.rows:
                        choices[key][j][v] = digest(sec.data())
    return slots,choices


def extra(p,sources,options,predicted):
    locs = sorted({f["destination"] for proposals,_ in predicted.values() for f in proposals
                   if f["name"]=="read.rs:570:9"})
    contexts = {loc:context(p,loc) for loc in locs}
    arrays = tables(p,options)
    reader,qualified = select_aliases(p,sources,options,contexts)
    slots,visitors = visit_choices(p,qualified)
    targets = {v for tree in visitors.values() for entries in tree.values() for v in entries}
    _,p.calls,_ = S["external_refs"](p.text,p.rows,targets)
    requests = {}
    for v,(ps,miss) in predicted.items():
        key = p.rows[v]["source"]["body_sha256"]
        obj,t,raw,refs = sources[key]
        for j,k,a,s in refs:
            if k!=2 or (j,"data") not in miss:
                continue
            own,r = p.resolve(obj,s)
            if own.get_section(r["st_shndx"]).name.startswith(".rodata") and fields(own,r):
                role,_,rel = H["identify"](p,obj,t,k,s)
                if role=="switch" and all(0<=off<len(raw) for off in rel):
                    require(v not in requests,"single switch")
                    requests[v] = rel
    require(len(contexts)==4 and len(requests)==14,"reader clusters and switches")
    switches = H["switches"](p,requests) if requests else {}
    old = []
    for v,(ps,miss) in predicted.items():
        key = p.rows[v]["source"]["body_sha256"]
        obj,t,raw,refs = sources[key]
        chosen = [f["destination"] for f in ps if f["name"]=="read.rs:570:9"]
        if chosen:
            loc, = chosen
            selected = contexts[loc]["selected"]
            for f in ps:
                if f["role"] not in selected:
                    continue
                if f["role"]=="wrapper" and f["name"]!="peek_error":
                    continue
                if f["role"]=="reader" and not f["name"].endswith("9parse_str"):
                    continue
                addr = selected[f["role"]]
                if f["role"]=="reader":
                    require(addr in slots[key],"reader alias exists in compiled source")
                if addr!=f["destination"]:
                    old.append(dict(id=p.rows[v]["id"],predicted=struct.pack("<i",f["destination"]+
                                    f["addend"]-f["offset"]-v).hex(),**f))
                if f["role"]=="reader":
                    f["name"] = reader
                f.update(destination=addr,context=loc,selection="outside reader majority",basis="trial")
                f.pop("support",None)
        # Multiple enum instantiations emit the same caller section. Test
        # the entire qualified visitor set instead of selecting a type name.
        for j,entries in visitors[key].items():
            fields_here = [f for f in ps if f["offset"]==j]
            off,k,a,s = next(x for x in refs if x[0]==j)
            addr,site = H["destination"](p,v,"branch",sorted(entries))
            for before in fields_here:
                if before["destination"]!=addr:
                    previous = before["destination"]+a-j-v
                    old.append(dict(id=p.rows[v]["id"],predicted=struct.pack("<i",previous).hex(),**before))
            ps[:] = [f for f in ps if f["offset"]!=j]
            miss[:] = [m for m in miss if m[0]!=j]
            if addr is None:
                miss.append((j,"no outside visitor reference"))
            else:
                ps.append(dict(offset=j,kind=k,addend=a,role="visitor",
                               name="serde_core::de::Visitor::visit_str",basis="trial",
                               destination=addr,helper_unlinked_sha256=entries[addr],support=site))
        array = None
        if key in arrays:
            table,starts,values = arrays[key]
            array,site = H["destination"](p,v,"address",starts)
        for i,(j,k,a,s) in enumerate(refs):
            if k!=2:
                continue
            if (j,"data") in miss and v in switches:
                own,r = p.resolve(obj,s)
                if own.get_section(r["st_shndx"]).name.startswith(".rodata") and fields(own,r):
                    miss.remove((j,"data"))
                    ps.append(dict(offset=j,kind=k,addend=a,role="switch",name="variant switch",
                                   destination=switches[v],basis="direct"))
            if array is None:
                continue
            address = array
            if j==table and (j,"data") in miss:
                miss.remove((j,"data"))
                ps.append(dict(offset=j,kind=k,addend=a,role="array",name="ordered variant slices",
                               destination=address,basis="trial",elements=len(values),support=site))
            if (j,"literal") in miss:
                literals = {literal(p,o,fields_[i][3]) for o,_,_,fields_ in options[key]}
                if len(literals)!=1:
                    continue
                value, = literals
                if values.count(value)!=1:
                    continue
                item = address+16*values.index(value)
                miss.remove((j,"literal"))
                ps.append(dict(offset=j,kind=k,addend=a,role="literal",name=digest(value),
                               destination=p.slots[item],basis="trial",pointer=item,support=site))
        ps.sort(key=lambda f:f["offset"])
    data,info = bytearray(),[]
    for v,addr in sorted(switches.items()):
        words = requests[v]
        raw = struct.pack("<"+"i"*len(words),*(v+x-addr for x in words))
        require(raw==p.ro[addr-p.base:addr-p.base+len(raw)],"entire compiler switch")
        info.append(dict(id=p.rows[v]["id"],address=addr,length=len(raw),offset=len(data),sha256=digest(raw)))
        data.extend(raw)
    return old,contexts,info,bytes(data)


def compare(args):
    X["reader_location"](args.cache)
    p = S["Placement"](args.deps)
    sources,options = cohort(p,args)
    predicted,old = Y["proposals"](p,sources)
    extra_trials,contexts,tables,blob = extra(p,sources,options,predicted)
    old.extend(extra_trials)
    ids = {r["id"]:v for v,r in p.rows.items()}
    for v,r in p.rows.items():
        raw = sources[r["source"]["body_sha256"]][2]
        r["original_equal"] = sum(a==b for a,b in zip(raw,read(p.text,v,len(raw))))
    for f in old:
        f["agreed"] = read(p.text,ids[f["id"]]+f["offset"],4)==bytes.fromhex(f["predicted"])
    inputs = dict(baseline_sha256=BASE,inputs=WAVES,aux_lock=Y["LOCK"],reader_support=p.reader_support,
                  error_anchors=p.anchors,contexts=contexts,tables=tables)
    result = X["score"](p,sources,predicted,old,inputs)
    result["linked-tables.bin"] = blob
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("registry","enc","deps"):
        parser.add_argument(item,type=Path)
    parser.add_argument("--cache",type=Path,default=Path.home()/".cargo/registry/cache")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
