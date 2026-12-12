"""Rebuild the remaining registered ruint JSON caller bodies and two switch tables."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
M = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-msgpack-link/rebuild.py"))
S,T = M["S"],M["T"]
read,digest,require,fields = (S[k] for k in ("read","digest","require","fields"))
BIG,SMALL = 0x29ff420,0x29ffa30


def callers(p):
    path = PACKET.parent/"RE-002-node115-thinlto-wave4-census/census.json"
    census = {r["start"]:r for r in json.loads(path.read_bytes())["records"] if r.get("crate")=="ruint"}
    rows,functions = {},{}
    for first in (BIG,SMALL):
        key = census[first]["source_body_sha256"]
        obj,sym = p.sections[key][0]
        _,_,hits = p.function(obj,sym)
        require(hits==sorted(v for v,r in census.items() if r["source_body_sha256"]==key)
                and len(hits)==2,"two complete caller FDEs")
        for va in hits:
            rows[va] = census[va]
            functions[va] = obj,sym
    return rows,functions


def other_operand(p,va,j,a=-4):
    require(va in p.frames and va not in p.rows and 0<=j<=p.frames[va]-va-4,"outside helper only")
    return va+j-a+struct.unpack("<i",read(p.text,va+j,4))[0]


def source_sites(p,obj,sym):
    path,line,col = S["R"]["source_location"](obj,sym)
    tail = path[path.rindex(b"/src/"):]
    require(path.endswith(b"/serde_json-1.0.151"+tail),"serde_json version")
    suffix = b"/z_vendor/serde_json"+tail
    require(p.ro.count(suffix+b"\0")==1,"vendor path")
    end = p.ro.index(suffix+b"\0")+len(suffix)
    start = p.ro.rindex(b"\0",0,end)+1
    expected = struct.pack("<QQII",0,end-start,line,col)
    lo = p.relro["sh_addr"]
    hits = sorted(k for k,v in p.slots.items() if v==p.base+start and
                  lo<=k<=lo+p.relro["sh_size"]-24 and read(p.relro,k,24)==expected)
    return f"{tail.decode()}:{line}:{col}",hits


def switch_table(p,caller,va,obj,t):
    source = obj.get_section(t["st_shndx"]).data()
    refs = fields(obj,t)
    require(source==bytes(132) and len(refs)==33,"33-entry switch table")
    for i,(j,k,a,s) in enumerate(refs):
        require(i*4==j and k==2 and s["st_shndx"]==caller["st_shndx"]
                and s["st_value"]==0 and 0<=a-j<caller["st_size"],"own text cases")
    targets = [va+a-j for j,k,a,s in refs]
    words = memoryview(p.ro).cast("i")
    matches = []
    for i in range(len(words)-len(refs)+1):
        pos = p.base+i*4
        if words[i]+pos==targets[0] and all(words[i+j]+pos==v for j,v in enumerate(targets)):
            matches.append(pos)
    addr, = matches
    data = struct.pack("<33i",*(v-addr for v in targets))
    require(p.ro[addr-p.base:addr-p.base+len(data)]==data,"complete independent switch")
    return addr,data


def evidence(p,functions):
    obj,sym = functions[BIG]
    bindings,labels,opts = {},{},{}
    failed,helpers = {},set()
    for j,k,a,ref in fields(obj,sym):
        if ref.name in p.imports:
            continue
        owner,t = p.resolve(obj,ref)
        code = owner.filename,t["st_shndx"]
        if code in bindings:
            continue
        bindings[code] = j
        sec = owner.get_section(t["st_shndx"])
        if sec.name.startswith(".text"):
            try:
                _,fn,hits = p.function(owner,t)
            except ValueError as exc:
                require(str(exc).startswith("no matching callee "),"unexpected lookup failure")
                failed[j] = dict(symbol=T["report_name"](t.name),length=len(sec.data()),sha256=digest(sec.data()))
                labels[j] = failed[j]["symbol"]
                continue
            labels[j] = T["report_name"](fn.name)
            opts[j] = hits
            helpers.update(hits)
        elif sec.name.startswith(".data.rel.ro"):
            if len(sec.data())==24:
                labels[j],opts[j] = source_sites(p,owner,t)
            else:
                labels[j] = "Expected vtable"
                opts[j],_ = p.vtables(owner,t)
        else:
            require(j==157 and sec.name.startswith(".rodata"),"switch section")
            labels[j] = "JSON switch"
    require(set(failed)=={123,292,1182},"independent helper misses")
    p.labels,p.calls,_ = S["external_refs"](p.text,p.rows,helpers)
    p.names,p.opts = labels,opts
    p.refs = {j:p.resolve(obj,ref) for j,k,a,ref in fields(obj,sym) if ref.name not in p.imports}
    return bindings,failed


def discriminate(p,n):
    obj,t = p.refs[n]
    if n==429:
        # Equal-length FromStr wrappers have different width-specific pow2 callees.
        j,k,a,s = next(f for f in fields(obj,t) if "from_str_radix_pow2" in f[3].name)
        _,_,candidates = p.function(obj,s)
        require(k==4 and len(candidates)==3,"power-of-two parsers")
    else:
        # The incorrect GOT choices differ only in their embedded format messages.
        j,k,a,s = next(f for f in fields(obj,t) if f[1]==2 and
                       p.resolve(obj,f[3])[0].get_section(p.resolve(obj,f[3])[1]["st_shndx"]).name.startswith(".rodata"))
        message,candidates = p.literal(*p.resolve(obj,s))
        require(len(candidates)==1 and message,"distinct format message")
    hits = [v for v in p.opts[n] if other_operand(p,v,j,a) in candidates]
    require(len(hits)==(2 if n==429 else 1),"semantic helper filter")
    return hits,dict(offset=j,targets=candidates,qualified=hits)


def parse_str_slot(p):
    _,rejected = p.refs[292]
    proof = {}
    for name,(obj,t) in p.symbols.items():
        if "17peek_invalid_type17" not in name or t["st_size"]!=775:
            continue
        for j,k,a,s in fields(obj,t):
            if s.name!=rejected.name or k!=9:
                continue
            _,_,hits = p.function(obj,t)
            for va in hits:
                proof[va] = dict(field=j,destination=other_operand(p,va,j,a))
    slot, = {r["destination"] for r in proof.values()}
    require(len(proof)==8 and slot in p.got and p.got[slot] in p.frames,"parse_str GOT consensus")
    return slot,proof


def reference(p,index,v):
    return S["closest_reference"](p.labels if index in (591,1409,1422,1435) else p.calls,p.opts[index],v)


def error_path(p,v,index):
    # Direct builds of the two error functions miss. Use three independent callers.
    integer,site = reference(p,198,v)
    obj,t = p.refs[198]
    _,want = p.refs[index]
    j,k,a,s = next(f for f in fields(obj,t) if f[3].name==want.name)
    require(k==4,"parse_integer branch")
    addr = other_operand(p,integer,j,a)
    require(addr in p.frames,"error function boundary")
    for check in ((644,915) if index==123 else (1296,)):
        sibling,_ = reference(p,check,v)
        owner,fn = p.refs[check]
        qualified = [other_operand(p,sibling,j,a) for j,k,a,s in fields(owner,fn)
                     if k==4 and s.name==want.name]
        require(qualified and set(qualified)=={addr},"coherent JSON error path")
    return addr,dict(integer=integer,call=site,field=j)


def drops(p,v,body):
    # Find independent functions referencing the same parser, both container
    # terminators and fix_position. Compare regular and exceptional cleanup
    # separately. Never feed a measured branch to this search.
    ordered = sorted(p.frames)
    by_site = {}
    for n in (198,644,915,1296):
        dst,_ = reference(p,n,v)
        refs = {}
        for site in p.calls[dst]:
            owner = ordered[bisect_right(ordered,site)-1]
            if owner not in p.rows and site+5<=p.frames[owner]:
                refs.setdefault(owner,[]).append(site)
        by_site[n] = refs
    neighbors = set.intersection(*(set(x) for x in by_site.values()))
    proof = {}
    # Source tail has four rel32 drop calls separated by 13 bytes, then
    # _Unwind_Resume and panic_in_cleanup. Scan for that shape in peers.
    tail = [j-len(body) for j,k,a,s in fields(*p.functions_big) if j>=1482]
    require(tail==[-57,-44,-31,-18,-10,-4],"cleanup tail")
    for peer in sorted(neighbors,key=lambda w:abs(w-v)):
        end = p.frames[peer]
        if end-peer<57 or len(by_site[198][peer])!=2:
            continue
        if any(read(p.text,end+j-1,1)!=b"\xe8" for j in tail[:5]):
            continue
        if other_operand(p,peer,end-peer-10)!=p.imports["_Unwind_Resume"]:
            continue
        if other_operand(p,peer,end-peer-4)!=p.slot_for(p.opts[1535][0]):
            continue
        # Both orders of the map and sequence paths occur.
        last = max(by_site[644][peer]+by_site[915][peer])
        normal = last+1+(932-915)
        if normal+4>end or read(p.text,normal-4,4)!=body[928:932]:
            continue
        cleanup = {other_operand(p,peer,end-peer+j) for j in tail[:4]}
        if len(cleanup)!=1:
            continue
        regular = other_operand(p,peer,normal-peer)
        unusual, = cleanup
        if any(loc not in p.frames or loc in p.rows for loc in (regular,unusual)):
            continue
        proof[peer] = dict(regular=regular,cleanup=unusual,normal_field=normal)
        if len(proof)==2:
            break
    require(len(proof)==2,"two independent neighboring cleanup paths")
    pair, = {(r["regular"],r["cleanup"]) for r in proof.values()}
    return pair,proof


def compare(args):
    prefix,manifest,lock = M["CASES"]["matrix"]
    require(digest(args.lock.read_bytes())==lock and
            digest(args.lock.with_name("Cargo.toml").read_bytes())==manifest,"matrix build")
    p = S["Placement"](args.deps)
    M["load"](p,args.deps,"matrix")
    p.rows,funcs = callers(p)
    p.functions_big = funcs[BIG]
    bindings,failed = evidence(p,funcs)
    parse_slot,parse_proof = parse_str_slot(p)
    slots = {292:parse_slot,1415:p.slot_for(p.opts[1415][0]),1535:p.slot_for(p.opts[1535][0])}
    require(len(p.opts[1415])==len(p.opts[1535])==1,"unique core panic helpers")
    parsers,proof = discriminate(p,429)
    filters = {429:proof}
    for n in (607,1372,1428):
        qualified,filters[n] = discriminate(p,n)
        slots[n] = p.slot_for(qualified[0])
    output,tables,records = bytearray(),bytearray(),[]
    for va,row in sorted(p.rows.items()):
        obj,sym = funcs[va]
        body = obj.get_section(sym["st_shndx"]).data()
        require(len(body)==sym["st_size"] and sym["st_value"]==0 and
                va+len(body)==p.frames[va]==row["end"],"complete FDE")
        extra = {}
        if len(body)==1539:
            pair,extra["cleanup_peers"] = drops(p,va,body)
            table,data = switch_table(p,sym,va,*p.refs[157])
            extra["table"] = dict(address=table,length=len(data),offset=len(tables),sha256=digest(data))
            tables.extend(data)
        placed,first,control = bytearray(body),bytearray(body),bytearray(body)
        placements = []
        for off,k,a,ref in fields(obj,sym):
            require(k in (2,4,9) and body[off:off+4]==bytes(4),"compiler field")
            support = initial = None
            opts = []
            if ref.name in p.imports:
                name = ref.name
                addr = p.imports[name]
            else:
                owner,t = p.resolve(obj,ref)
                n = bindings[owner.filename,t["st_shndx"]]
                name = p.names[n]
                if n in slots:
                    addr = slots[n]
                    opts = [p.slot_for(v) for v in p.opts.get(n,[])]
                elif n==157:
                    addr = table
                elif n in (123,1182):
                    addr,support = error_path(p,va,n)
                elif n==429:
                    opts = parsers
                    addr = min(opts,key=lambda v:abs(va-v))
                elif n==932:
                    addr = pair[0 if off==932 else 1]
                    initial,support = reference(p,n,va)
                    opts = [addr,initial]
                else:
                    opts = p.opts[n]
                    addr,support = reference(p,n,va)
            if not opts:
                opts = [addr]
            alternate = opts[(opts.index(addr)+1)%len(opts)] if len(opts)>1 else addr+8
            for buf,value in ((placed,addr),(first,initial or addr),(control,alternate)):
                struct.pack_into("<i",buf,off,value+a-va-off)
            placements.append(dict(offset=off,kind=k,addend=a,name=name,destination=addr,support=support,
                                   initial=initial or addr,control_destination=alternate,candidates=len(opts)))
        native = read(p.text,va,len(body))
        require(digest(body)==row["source_body_sha256"] and digest(native)==row["target_body_sha256"],"original hashes")
        require(placed==native and control!=native,f"independent comparison at {va:#x}")
        records.append(dict(id=f"node115-w4-thinlto-vendored-crates-{va:x}",length=len(body),offset=len(output),
                            unlinked_sha256=digest(body),sha256=digest(placed),member=obj.filename,
                            symbol=T["report_name"](sym.name),before_raw_equal_bytes=sum(x==y for x,y in zip(body,native)),
                            initial_mismatches=sum(x!=y for x,y in zip(first,native)),
                            control_mismatches=sum(x!=y for x,y in zip(control,native)),fields=placements,**extra))
        output.extend(placed)
    report = dict(target_sha256=S["TARGET"],manifest=manifest,lock=lock,build=prefix,records=records,
                  parser_slot=slots[292],parser_peers=parse_proof,unmatched_helpers=failed,filters=filters)
    return {"linked-code.bin":bytes(output),"linked-tables.bin":bytes(tables),
            "linked-comparison.json":(json.dumps(report,indent=2,sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("lock",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
