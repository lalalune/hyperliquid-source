"""Rebuild the shared references of the second wave 20 JSON monomorphization cohort."""
from bisect import bisect_right
import argparse
from collections import Counter,defaultdict
import json
from pathlib import Path
import re
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
CENSUS = PACKET.parent/"RE-005-node115-wave20-serde-json-b-census"
H = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-shared-link/rebuild.py"))
S,T = H["S"],H["T"]
digest,fields,read,require = (H[k] for k in ("digest","fields","read","require"))
REGISTRY = "c691f8d989076af30b8b2fb8dcf4037eee01a3fce31d5dfc0eb1de0b3597362b"
WINDOWS = "af56dd62f2003662a126b555f2cd4a7e2d96fdf715f3d3552f09c1de4f6d903f"
LOCK = "686293e8b0f462122ffcc2a4ea90d6411f7555b7bda1874997776ee1847afc75"


def cohort(p,args):
    records = args.registry.read_bytes()
    census = (args.census/"windows.json").read_bytes()
    require(digest(records)==REGISTRY and digest(census)==WINDOWS and
            digest((args.census/"harness/Cargo.lock").read_bytes())==LOCK,"baseline, census and locked harness")
    reg = {r["start"]:r for r in json.loads(records)["windows"]}
    doc = json.loads(census)
    require(doc["target_binary"]["sha256"]==S["TARGET"],"JSON target")
    files = [f for f in sorted(args.deps.glob("hl_node115_sjb_bin-*.rcgu.o")) if
             f.name.split(".")[1].startswith(("hl_node115_sjb_bin","serde","alloc","core","std-","itoa","ryu"))
             and f.read_bytes()[:4]==b"\x7fELF"]
    objects,_ = T["objects"](files)
    p.symbols.update(objects)
    normalized = {re.sub(r"\.llvm\.\d+$","",name):pair for name,pair in objects.items()}
    details = {r["id"]:r for r in doc["window_details"]}
    sources,rows = {},{}
    for row in doc["windows"]:
        v = row["start"]
        sha = row["source"]["body_sha256"]
        item = details[row["id"]]
        current = reg[v]
        require(p.frames[v]==row["end"]==current["end"] and sha==current["source"]["body_sha256"]
                and row["target_body_sha256"]==current["target_body_sha256"]!=sha,"prior differing window")
        name = item["source_symbol"]
        obj,sym = normalized[name]
        if sha not in sources:
            body = obj.get_section(sym["st_shndx"]).data()
            refs = fields(obj,sym)
            require(digest(body)==sha and not sym["st_value"] and sym["st_size"]==len(body),"compiler section")
            sources[sha] = obj,sym,body,refs
        _,_,body,refs = sources[sha]
        ptr = row["relocations"]["pointer"]
        expected = [(f["offset"],f["kind"],f["addend"]) for f in doc[ptr[0]][ptr[1]]]
        require(len(body)==row["end"]-v and [(j,k,a) for j,k,a,s in refs]==expected
                and all(body[j:j+4]==bytes(4) for j,k,a,s in refs),"typed fields")
        rows[v] = dict(current,original_equal=item["raw_equal_bytes"],crate=item["crate"],alternate_id=row["id"])
    require(len(rows)==1278 and len(sources)==160 and
            sum(w["id"]!=w["alternate_id"] for w in rows.values())==181,"scope with wave A overlaps")
    return rows,sources,reg


def locations(p):
    table = defaultdict(list)
    lo,dr = p.relro["sh_addr"],p.relro.data()
    for off,addr in p.slots.items():
        if not lo<=off<=lo+len(dr)-24 or not p.base<=addr<p.base+len(p.ro):
            continue
        zero,n,line,col = struct.unpack_from("<QQII",dr,off-lo)
        if zero or not 15<n<256 or addr+n>p.base+len(p.ro):
            continue
        path = p.ro[addr-p.base:addr-p.base+n]
        if b"/z_vendor/serde_json/src/" in path:
            table[path.split(b"/")[-1],line,col].append(off)
    return table


def by_location(p,v,role,opts):
    addr,site = H["destination"](p,v,"address",opts)
    if role!="ser.rs:768:42":
        return addr,site,0
    # The two unreachable arms have neighboring 24-byte location records.
    peers = {a-24 for a in opts} & set(p.locations[b"ser.rs",747,42])
    other,ref = H["destination"](p,v,"address",sorted(peers))
    if ref is not None and (site is None or abs(v-ref)<abs(v-site)):
        return other+24,ref,24
    return addr,site,0


CRATES = {"140":"20068b6e96dc6c9bd23e01df8827e6c7e1f2fddd43c21810382803c136b99373",
          "154":"e7e9cc8b1b85264074fbcc02a88680c4096b1e47df8f739dceb03bf482f04bd6"}


def reader_location(cache):
    import tarfile
    from io import BytesIO
    snippets = []
    for version,line in (("140",570),("154",597)):
        crate = f"serde_json-1.0.{version}"
        blob = next(sorted(cache.glob("*/"+crate+".crate"))).read_bytes()
        require(digest(blob)==CRATES[version],"licensed JSON release")
        with tarfile.open(fileobj=BytesIO(blob),mode="r:gz") as archive:
            src = archive.extractfile(crate+"/src/read.rs").read().splitlines()
        snippets.append(src[line-3:line+1])
    require(snippets[0]==snippets[1] and snippets[0][2]==b"        self.index += 1;" and
            b"fn discard" in snippets[0][1],"reader increment source")


def identify(p,obj,k,s):
    if s.name in p.imports:
        return "import",s.name,[p.imports[s.name]]
    if not isinstance(s["st_shndx"],int) and s.name not in p.symbols:
        return "open","external",[]
    owner,t = p.resolve(obj,s)
    sec = owner.get_section(t["st_shndx"])
    name = sec.name
    if k==2:
        if name.startswith(".data.rel.ro") and sec["sh_size"]==24:
            path,line,col = S["R"]["source_location"](owner,t)
            if b"/serde_json-1.0.154/src/" not in path:
                return "open","location",[]
            file = path.split(b"/")[-1]
            if (file,line,col)==(b"read.rs",597,9):
                line = 570
            role = f"{file.decode()}:{line}:{col}"
            return "address",role,p.locations[file,line,col]
        if name.startswith(".rodata") and not fields(owner,t):
            raw = sec.data()
            if raw==b"internal error: entered unreachable code":
                kind = "unreachable"
            elif raw==b"".join(f"{n:02d}".encode() for n in range(100)):
                kind = "digits"
            elif name==".rodata.cst16":
                kind = "vector"
            else:
                return "open","literal",[]
            try:
                value,opts = p.literal(owner,t)
            except ValueError:
                return "open","literal",[]
            return "address",kind+" "+digest(value),opts
        return "open","data",[]
    if not name.startswith(".text") or "hl_node115_sjb_bin" in name or "15serialize_entry17h" in name:
        return "open","generic",[]
    try:
        _,fn,hits = p.function(owner,t)
    except ValueError:
        return "open","function",[]
    label = T["report_name"](fn.name)
    if k==9:
        if "panic_const_sub_overflow" in label:
            return "got",label,[H["G"]["core_slot"](p,owner,t)]
        slots = [slot for slot,w in p.got.items() if w in hits]
        if len(slots)==1:
            return "got",label,slots
        return "open","GOT aliases",[]
    require(k==4,"direct branch")
    return "branch",label,hits


def proposals(p,sources):
    p.locations = locations(p)
    p.got_options = {}
    cache = {}
    calls = set()
    for key,(obj,sym,body,refs) in sources.items():
        cache[key] = [(j,k,a,*identify(p,obj,k,s)) for j,k,a,s in refs]
        for j,k,a,role,name,opts in cache[key]:
            if role=="branch":
                calls.update(opts)
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,calls)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.ordered = sorted(p.frames)
    p.checked = {}
    predicted = {}
    alternatives = []
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        accepted,unknown = [],[]
        for j,k,a,role,name,opts in cache[key]:
            if not opts:
                unknown.append((j,name))
                continue
            if role=="address":
                addr,site,delta = by_location(p,v,name,opts)
            else:
                addr,site = H["destination"](p,v,role,opts)
                delta = 0
            if addr is None:
                unknown.append((j,"no outside reference"))
                continue
            trial = site is not None or name=="read.rs:570:9"
            field = dict(offset=j,kind=k,addend=a,role=role,name=name,destination=addr,
                         basis="trial" if trial else "direct")
            if site is not None:
                field.update(support=site,delta=delta)
            accepted.append(field)
        # These panics reference a message followed by its source location.
        # Pair the two adjacent LEAs in a separate, decoded caller. Keep
        # divergent predictions from the standalone text lookup as controls.
        index = {f["offset"]:f for f in accepted}
        for field in accepted:
            j = field["offset"]
            if not field["name"].startswith("unreachable "):
                continue
            other = index[j+7]
            require(other["name"].startswith("ser.rs:"),"location follows message")
            site = other["support"]-7
            first = p.ordered[bisect_right(p.ordered,site)-1]
            require(first not in p.rows and site+14<=p.frames[first],"independent LEA pair")
            body = read(p.text,first,site+14-first)
            pair = list(p.decoder.disasm_lite(body,first))[-2:]
            require([(pc,size,op) for pc,size,op,args in pair]==[(site,7,"lea"),(site+7,7,"lea")],
                    "adjacent RIP LEAs")
            addr = site+7+struct.unpack("<i",read(p.text,site+3,4))[0]
            opts, = [opts for off,k,a,role,name,opts in cache[key] if off==j]
            require(addr in opts and site in p.labels[addr],"complete literal and independent site")
            if addr!=field["destination"]:
                old = field["destination"]+field["addend"]-j-v
                alternatives.append(dict(id=row["id"],predicted=struct.pack("<i",old).hex(),**field))
            field.update(destination=addr,support=site,paired_location=j+7)
        predicted[v] = accepted,unknown
    return predicted,alternatives


def compare(args):
    reader_location(args.cache)
    p = S["Placement"](args.deps)
    p.rows,sources,reg = cohort(p,args)
    predicted,alternatives = proposals(p,sources)
    inputs = dict(baseline_sha256=REGISTRY,lock=LOCK,census_sha256=WINDOWS,reader_sources=CRATES)
    require(len(alternatives)==62,"replaced independent text trials")
    addrs = {r["id"]:v for v,r in p.rows.items()}
    for field in alternatives:
        at = addrs[field["id"]]+field["offset"]
        require(read(p.text,at,4)!=bytes.fromhex(field["predicted"]),"replaced negative")
    return score(p,sources,predicted,alternatives,inputs)


def score(p,sources,predicted,alternatives,inputs):
    archives = {"linked":bytearray(),"partial":bytearray()}
    records = {"linked":[],"partial":[],"untouched":[]}
    failed = []
    totals,roles = Counter(),Counter()
    for v,(proposed,unknown) in predicted.items():
        row = p.rows[v]
        key = row["source"]["body_sha256"]
        obj,sym,raw,refs = sources[key]
        native = read(p.text,v,len(raw))
        require(digest(native)==row["target_body_sha256"],"original target")
        before = sum(a==b for a,b in zip(raw,native))
        require(before==row["original_equal"],"original raw count")
        links = []
        placed,control = bytearray(raw),bytearray(raw)
        direct = 0
        for field in proposed:
            j = field["offset"]
            disp = field["destination"]+field["addend"]-j-v
            value = struct.pack("<i",disp)
            if value!=native[j:j+4]:
                failed.append(dict(id=row["id"],predicted=value.hex(),**field))
                unknown.append((j,"rejected"))
                continue
            placed[j:j+4] = value
            struct.pack_into("<i",control,j,disp+8)
            require(control[j:j+4]!=native[j:j+4],"shifted field")
            links.append(field)
            if field["basis"]=="direct":
                direct += sum(a!=b for a,b in zip(value,raw[j:j+4]))
            roles[field["basis"]+" "+field["role"]] += 1
        gaps = {j+i for j,_ in unknown for i in range(4)}
        require(all(a==b or i in gaps for i,(a,b) in enumerate(zip(placed,native))),"unexpected non-field change")
        require(len(unknown)+len(links)==len(refs),"field count")
        totals.update(unresolved=len(unknown),placed=len(links),relocations=len(refs))
        if not links:
            records["untouched"].append(row["id"])
            continue
        mode = "partial" if unknown else "linked"
        require((placed==native)==(mode=="linked"),"complete versus partial")
        entry = dict(id=row["id"],census_id=row["alternate_id"],length=len(placed),offset=len(archives[mode]),
                     dependency=row["dependency"],unlinked_sha256=key,target_body_sha256=digest(native),
                     before_raw_equal_bytes=before,direct_raw_equal_bytes=before+direct,
                     after_raw_equal_bytes=sum(a==b for a,b in zip(placed,native)),fields=links)
        control_count = sum(control[j+i]!=native[j+i] for j in
                            (f["offset"] for f in links) for i in range(4))
        if mode=="linked":
            entry.update(linked_sha256=digest(placed),sha256=digest(placed),member=obj.filename,
                         symbol=T["report_name"](sym.name),control_mismatches=control_count)
        else:
            entry.update(partial_sha256=digest(placed),unresolved=sorted(unknown),
                         control_field_mismatches=control_count)
        records[mode].append(entry)
        archives[mode].extend(placed)
    require(totals["placed"]+totals["unresolved"]==totals["relocations"],"relocation denominator")
    exact = dict(target_sha256=S["TARGET"],records=records["linked"],**inputs)
    remaining = dict(target_sha256=S["TARGET"],records=records["partial"],rejected=failed,
                     superseded=alternatives,
                     untouched=records["untouched"],all_fields=totals,all_placed_roles=roles)
    return {"linked-code.bin":bytes(archives["linked"]),"partial-code.bin":bytes(archives["partial"]),
            "linked-comparison.json":(json.dumps(exact,indent=2,sort_keys=True)+"\n").encode(),
            "partial-comparison.json":(json.dumps(remaining,sort_keys=True,separators=(",",":"))+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("registry",type=Path)
    parser.add_argument("--census",type=Path,default=CENSUS)
    parser.add_argument("--cache",type=Path,default=Path.home()/".cargo/registry/cache")
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
