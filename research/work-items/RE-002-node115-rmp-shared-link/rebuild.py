"""Check named shared references in the remaining non-dispatch rmp-serde cohort."""
from bisect import bisect_right
from collections import Counter
import argparse
import json
from pathlib import Path
import runpy
import struct

import capstone

PACKET = Path(__file__).resolve().parent
G = runpy.run_path(str(PACKET.parent/"RE-002-node115-rmp-inner-shared-link/rebuild.py"))
M = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-msgpack-link/rebuild.py"))
S,T = G["S"],G["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))
WAVES = {
    "RE-005-node115-wave20-rmp-serde-a-census/harness":"eb789cf8659174cbd42cf6bccca69e50611be3634cfd0d22c4117ea875bf547c",
    "RE-005-node115-wave20-rmp-serde-b-census/harness":"5dd8df1d57ade33b40f16b591aad592ea15c7c5aca218009b4928df63e39fbba",
    "RE-005-node115-wave20-rmp-serde-c-census/harness":"d0d499fbab29a8036b09659f0409793ea2c42409493a97d7270ff1214ae0973f",
    "RE-002-node115-ser-encode-wave14-census/harness":"daa6d8f1e844641c5b1c5c681524b143b868fd65dead9ee9ea9bf94a48035315",
    "RE-002-node115-rmp-serde-opaque-containers-census/harness":"aee90270d2832405145bdd582b0a20b4b7ecdbbcfe63fb085031519fd0b794ac",
    "RE-002-node115-rust-vendor-wave7-census/w7_serde_json_rmp_exact":"730bd454d76ed4b2447f0951ec37d7aca44f74fdb5926d12f19017b68ef57b1a",
    "RE-002-node115-rmp-serde-json-monomorph-census/harness":G["INPUTS"]["json-monomorph"],
    "RE-002-node115-rmp-serde-std-visitors-census/harness":G["INPUTS"]["std-visitors"]}


def cohort(registry):
    prior = (PACKET.parent/"RE-002-node115-rmp-serializer-link/linked-comparison.json").read_bytes()
    require(digest(prior)=="e41f51d2e6826508556376ecabbdf4a9b854f27f9f5c5b05f78818c032a9db61","earlier serializers")
    credited = {w["id"] for w in json.loads(prior)["records"]}
    raw = registry.read_bytes()
    require(digest(raw)=="1483de8caffddcc83ded253cf0a1b621bcbe02dd0988aabd07bd99d29f882930","registry at 945759967")
    rows = {}
    for w in json.loads(raw)["windows"]:
        if not w["label"].startswith("rmp-serde ") or w["id"] in credited:
            continue
        if "any_inner" in w["label"] or "any_num" in w["label"] or w["source"]["body_sha256"]==w["target_body_sha256"]:
            continue
        rows[w["start"]] = w
    require(len(rows)==863,"non-dispatch cohort")
    return rows


def objects(p,args):
    checks = M["build"](args)
    for member,expect in WAVES.items():
        directory = args.waves if member.startswith("RE-005-") else PACKET.parent
        require(digest((directory/member/"Cargo.lock").read_bytes())==expect,"locked harness "+member)
    specs = ((args.enc,"hl_w20_rsa_*"),(args.enc,"*hl_node115_w20*"),
             (args.dec,"*hl_node115_rmp_json*"),(args.dec,"*hl_node115_rmp_stdv*"),
             (args.enc,"*hl_node115_ser_w14*"),(args.enc,"*hl_node115_rmp_opaq*"),
             (args.enc,"w7_serde_json_rmp_exact*"))
    for directory,pattern in specs:
        files = [f for f in directory.glob(pattern+"*.rcgu.o") if f.name.split(".")[1].startswith(
                 ("hl_","rmp","alloc","core","serde_core","serde_json","w7_serde")) and f.read_bytes()[:4]==b"\x7fELF"]
        require(files,"harness objects "+pattern)
        syms,_ = T["objects"](files)
        p.symbols.update(syms)
    for name in M["CASES"]:
        M["load"](p,args.deps,name)
    sources = {}
    for name,(obj,sym) in p.symbols.items():
        if "rmp_serde" in name and sym["st_info"]["type"]=="STT_FUNC":
            raw = obj.get_section(sym["st_shndx"]).data()
            sources.setdefault(digest(raw),(obj,sym))
    return checks,sources


def location(p,obj,t):
    path,line,col = S["R"]["source_location"](obj,t)
    if path==G["EOF"]:
        require((line,col)==(37,0),"short read")
        tail = path
        role = "EOF"
    elif b"/rmp-serde-1.3.0/src/" in path:
        tail = b"/z_vendor/rmp-serde/src/"+path.split(b"/")[-1]
        role = f"{tail.decode()}:{line}:{col}"
    else:
        require(b"/library/" in path,"Rust location")
        tail = path[path.index(b"/library/"):]
        role = f"{tail.decode()}:{line}:{col}"
    if role not in p.locations:
        possible = []
        lo = p.relro["sh_addr"]
        data = p.relro.data()
        for slot,val in p.slots.items():
            if not lo<=slot<=lo+len(data)-24:
                continue
            zero,n,l,c = struct.unpack_from("<QQII",data,slot-lo)
            if (zero,l,c)!=(0,line,col) or not p.base<=val<=p.base+len(p.ro)-n:
                continue
            text = p.ro[val-p.base:val-p.base+n]
            if text==tail or (role!="EOF" and text.endswith(tail)):
                possible.append(slot)
        p.locations[role] = sorted(possible)
    return role,p.locations[role]


def identify(p,obj,sym,k,s):
    if s.name in p.imports:
        return "import",s.name,[p.imports[s.name]]
    if not isinstance(s["st_shndx"],int) and s.name not in p.symbols:
        return "open","external",[]
    owner,t = p.resolve(obj,s)
    section = owner.get_section(t["st_shndx"])
    name = section.name
    if k==2:
        if name.startswith(".data.rel.ro") and section["sh_size"]==24:
            role,opts = location(p,owner,t)
            return "address",role,opts
        if name.startswith(".rodata"):
            relocs = fields(owner,t)
            if relocs and owner is obj and all(s["st_shndx"]==sym["st_shndx"] and
                    s["st_value"]==0 and k==2 and off==i*4 for i,(off,k,a,s) in enumerate(relocs)):
                require(section.data()==bytes(4*len(relocs)),"zero switch table")
                return "switch","marker switch",[a-off for off,k,a,s in relocs]
            if not relocs:
                try:
                    value,opts = p.literal(owner,t)
                except ValueError:
                    return "open","unknown literal",[]
                if len(value)>=4:
                    return "address","literal "+value.hex(),opts
        return "open","data",[]
    label = name.removeprefix(".text.").removeprefix("unlikely.")
    if (k==9 and label.startswith("_RN")) or (k==4 and any(marker in label for marker in
                                ("Marker5to_u8","11finish_grow","do_reserve_and_handle","7ext_len"))):
        try:
            _,fn,hits = p.function(owner,t)
        except ValueError:
            return "open","helper",[]
        if k==9:
            slots = [slot for slot,w in p.got.items() if w in hits]
            if len(slots)==1:
                return "got",T["report_name"](fn.name),slots
            return "open","GOT aliases",[]
        return "branch",T["report_name"](fn.name),hits
    return "open","call",[]


def switches(p,requests):
    words = memoryview(p.ro).cast("i")
    by_first = {v+rel[0]:v for v,rel in requests.items()}
    require(len(requests)==len(by_first),"distinct first targets")
    matches = {}
    for i in range(len(words)):
        addr = p.base+4*i
        v = by_first.get(addr+words[i])
        if v is None:
            continue
        rel = requests[v]
        if all(v+target==words[i+j]+addr for j,target in enumerate(rel)):
            require(v not in matches,"unique table position")
            matches[v] = addr
    require(matches.keys()==requests.keys(),"all switch placements")
    return matches


def references(p,objects):
    cache = {}
    calls,requests = set(),{}
    p.locations = {}
    for va,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj,sym = objects[key]
        require(va+sym["st_size"]==row["end"]==p.frames[va] and not sym["st_value"],"complete source and target extent")
        if key not in cache:
            cache[key] = [(j,k,a,*identify(p,obj,sym,k,s)) for j,k,a,s in fields(obj,sym)]
        for j,k,a,kind,name,opts in cache[key]:
            if kind=="branch":
                calls.update(opts)
            if kind=="switch":
                require(va not in requests and all(0<=d<sym["st_size"] for d in opts),"switch bounds")
                requests[va] = opts
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,calls)
    p.decoder = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
    p.ordered = sorted(p.frames)
    p.checked = {}
    return cache,switches(p,requests)


def destination(p,v,kind,opts):
    if len(opts)==1:
        return opts[0],None
    refs = p.labels if kind=="address" else p.calls
    for _,addr,site in sorted((abs(v-u),addr,u) for addr in opts for u in refs[addr]):
        owner = p.ordered[bisect_right(p.ordered,site)-1]
        if owner in p.rows:
            continue
        if site not in p.checked:
            width = 7 if kind=="address" else 5
            if site+width>p.frames[owner]:
                continue
            raw = read(p.text,owner,site+width-owner)
            ins = next((i for i in p.decoder.disasm(raw,owner) if i.address==site),None)
            mnemonics = ("lea",) if kind=="address" else ("call","jmp")
            if ins is None or ins.size!=width or ins.mnemonic not in mnemonics:
                continue
            p.checked[site] = site+width+struct.unpack("<i",ins.bytes[-4:])[0]
        if p.checked[site]==addr:
            return addr,site
    return None,None


def compare(args):
    p = S["Placement"](args.deps)
    p.rows = cohort(args.registry)
    inputs,sources = objects(p,args)
    cache,tables = references(p,sources)
    archives = {"linked":bytearray(),"partial":bytearray()}
    records = {"linked":[],"partial":[],"untouched":[]}
    failed = []
    table_data = bytearray()
    totals,roles = Counter(),Counter()
    for v,row in sorted(p.rows.items()):
        key = row["source"]["body_sha256"]
        obj,sym = sources[key]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(v+len(raw)==p.frames[v] and digest(raw)==key,"source extent and hash")
        proposed,unplaced,metadata = [],[],{}
        for j,k,a,kind,name,opts in cache[key]:
            require(k in (2,4,9) and raw[j:j+4]==bytes(4),"compiler relocation")
            totals["relocations"] += 1
            if kind=="switch":
                addr,site = tables[v],None
                blob = struct.pack("<"+"i"*len(opts),*(v+d-addr for d in opts))
                require(blob==p.ro[addr-p.base:addr-p.base+len(blob)],"complete switch table")
                metadata["table"] = dict(address=addr,length=len(blob),offset=len(table_data),sha256=digest(blob))
                table_data.extend(blob)
            else:
                addr,site = destination(p,v,kind,opts)
            if addr is None:
                unplaced.append(j)
                continue
            proposed.append(dict(offset=j,kind=k,addend=a,role=kind,name=name,destination=addr,support=site))
        # Freeze all predictions for this body before checking any of them.
        native = read(p.text,v,len(raw))
        require(digest(native)==row["target_body_sha256"],"original target")
        links = []
        placed,control = bytearray(raw),bytearray(raw)
        for field in proposed:
            j = field["offset"]
            disp = field["destination"]+field["addend"]-j-v
            value = struct.pack("<i",disp)
            if value!=native[j:j+4]:
                failed.append(dict(id=row["id"],predicted=value.hex(),**field))
                unplaced.append(j)
                continue
            placed[j:j+4] = value
            struct.pack_into("<i",control,j,disp+8)
            require(control[j:j+4]!=native[j:j+4],"shifted field")
            links.append(field)
            roles[field["role"]] += 1
        gaps = {j+i for j in unplaced for i in range(4)}
        require(all(a==b or i in gaps for i,(a,b) in enumerate(zip(placed,native))),"unexpected non-field change")
        totals.update(unresolved=len(unplaced),placed=len(links))
        if not links:
            records["untouched"].append(row["id"])
            continue
        mode = "partial" if unplaced else "linked"
        require((placed==native)==(mode=="linked"),"complete versus partial")
        offset = len(archives[mode])
        entry = dict(id=row["id"],length=len(placed),offset=offset,dependency=row["dependency"],
                     unlinked_sha256=digest(raw),target_body_sha256=digest(native),
                     before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                     after_raw_equal_bytes=sum(a==b for a,b in zip(placed,native)),fields=links,**metadata)
        control_count = sum(control[j+i]!=native[j+i] for j in
                            (f["offset"] for f in links) for i in range(4))
        if mode=="linked":
            entry.update(linked_sha256=digest(placed),sha256=digest(placed),member=obj.filename,
                         symbol=T["report_name"](sym.name),control_mismatches=control_count)
        else:
            entry.update(partial_sha256=digest(placed),unresolved_offsets=sorted(unplaced),
                         control_field_mismatches=control_count)
        records[mode].append(entry)
        archives[mode].extend(placed)
    require(totals["placed"]+totals["unresolved"]==totals["relocations"],"relocation denominator")
    exact = dict(target_sha256=S["TARGET"],inputs=inputs,locks=WAVES,records=records["linked"])
    remaining = dict(target_sha256=S["TARGET"],records=records["partial"],rejected=failed,
                     untouched=records["untouched"],all_fields=totals,all_placed_roles=roles)
    return {"linked-code.bin":bytes(archives["linked"]),"partial-code.bin":bytes(archives["partial"]),
            "linked-tables.bin":bytes(table_data),
            "linked-comparison.json":(json.dumps(exact,indent=2,sort_keys=True)+"\n").encode(),
            "partial-comparison.json":(json.dumps(remaining,sort_keys=True,separators=(",",":"))+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("registry","enc","dec","deps","cs","original","matrix"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--waves",type=Path,default=PACKET.parent)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
