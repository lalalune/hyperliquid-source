"""Place 26 hashbrown reserve_rehash bodies through outside panic and unwind references."""
from bisect import bisect_left, bisect_right
from collections import defaultdict
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
F = runpy.run_path(str(PACKET.parent/"RE-002-node115-fmt-string-link/rebuild.py"))
Z,S,T,digest,fields,require,read = (F[k] for k in ("Z","S","T","digest","fields","require","read"))
CENSUS = "9d547a0cecce39ab862f714ae5c1b4f3a8974c3b7f6fa48206091e9c6fc6540f"
LOCK = "33c2bc1015681071a211ed9739f65194583115291b8e092ccde7d940e3c98bf4"
RAW = b"/hashbrown-0.15.2/src/raw/mod.rs"
LOCATION = b"/z_vendor"+RAW


def sources(p,args,select=lambda w:w["crate"]=="hashbrown" and "reserve_rehash" in w["source_symbol"]):
    registry = args.registry.read_bytes()
    previous = (args.vd/"windows.json").read_bytes()
    lock = (args.vd/"harness/Cargo.lock").read_bytes()
    require(digest(registry)==Z["REGISTRY"] and digest(previous)==CENSUS and digest(lock)==LOCK,
            "previous records")
    reg = {w["start"]:w for w in json.loads(registry)["windows"]}
    p.rows,p.got_options = {},{}
    templates = {}
    for w in json.loads(previous)["records"]:
        if not select(w):
            continue
        v = w["start"]
        key = w["source_body_sha256"]
        r = reg[v]
        require(w["id"]==r["id"] and key==r["source"]["body_sha256"]!=r["target_body_sha256"] and
                w["end"]==r["end"]==p.frames[v]==v+w["bytes"] and v not in p.rows,"registered FDE")
        p.rows[v] = dict(r,alternate_id=w["id"],original_equal=w["raw_equal_bytes"])
        require(templates.setdefault(key,w)["relocations"]==w["relocations"],"common layout")
    prior, = [v for v,r in reg.items() if r["label"]=="alloc::alloc::handle_alloc_error"]
    row = reg[prior]
    require(prior not in p.rows and p.frames[prior]==prior+19 and
            row["target_body_sha256"]==row["source"]["body_sha256"]==digest(read(p.text,prior,19)),
            "independently placed allocation wrapper")
    p.alloc_error = prior
    aliases = defaultdict(list)
    p.symbols = {}
    for path in sorted(args.deps.glob("hl_w20_vd_bin*-*.rcgu.o")):
        if not path.name.split(".")[1].startswith(("hl_w20_vd_lib","hl_w20_vd_bin","core-","alloc-")):
            continue
        if path.read_bytes()[:4]!=b"\x7fELF":
            continue
        syms,_ = T["objects"]([path])
        p.symbols.update(syms)
        for n,(o,t) in syms.items():
            if t["st_info"]["type"]!="STT_FUNC":
                continue
            raw = o.get_section(t["st_shndx"]).data()
            key = digest(raw)
            if key in templates:
                aliases[key].append((o,t,raw))
    compiled = {}
    identities = []
    for key,w in templates.items():
        require(key in aliases,"compiled template")
        matches = sorted(aliases[key],key=lambda z:(T["report_name"](z[1].name)!=w["source_symbol"],
                                                   z[0].filename,T["report_name"](z[1].name)))
        obj,t,raw = matches[0]
        refs = fields(obj,t)
        expected = [(f["offset"],f["kind"],f["addend"],f["width"]) for f in w["relocations"]]
        require(t["st_value"]==0 and t["st_size"]==len(raw)==w["bytes"] and
                [(j,k,a,4) for j,k,a,s in refs]==expected,"source extent and fields")
        require(all(raw[j:j+4]==bytes(4) and k in (2,4,9) and a==-4 for j,k,a,s in refs),"PC-relative fields")
        compiled[key] = obj,t,raw,refs
        identities.append(dict(sha256=key,representative=w["source_symbol"],compiled=T["report_name"](t.name),
                               matches=len(matches)))
    return compiled,identities


CORE = b"/indexmap-2.7.1/src/map/core.rs"
PATHS = {RAW:LOCATION,CORE:b"/z_vendor/indexmap/src/map/core.rs"}
OVERFLOW = b"Hash table capacity overflow"


def descriptor(p,pos):
    if pos in p.slots:
        addr = p.slots[pos]-p.base
        base = p.relro["sh_addr"]
        if 0<=addr<len(p.ro) and base<=pos<=base+p.relro["sh_size"]-24:
            zero,n,l,c = struct.unpack("<QQII",read(p.relro,pos,24))
            if zero==0 and 0<n<256 and addr+n<=len(p.ro):
                for file,needle in PATHS.items():
                    if p.ro[addr:addr+n].endswith(needle):
                        return file,l,c


def cluster(p,slot):
    low = slot
    while descriptor(p,low-24):
        low -= 24
    table = {}
    while key:=descriptor(p,low):
        require(key not in table,"unique panic site within connected sequence")
        table[key] = low
        low += 24
    return table


def display(key):
    file,l,c = key
    return f"{file.decode()}:{l}:{c}"


def static_link(p,obj,ref,table):
    j,k,a,s = ref
    if s.name in p.imports:
        require(k==(4 if s.name=="_Unwind_Resume" else 9),"external transfer")
        return F["field"](ref,"import",p.imports[s.name],s.name)
    owner,t = p.resolve(obj,s)
    section = owner.get_section(t["st_shndx"])
    if k==2:
        require(section.name.startswith(".data.rel.ro") and section["sh_size"]==24,"location section")
        path,l,c = S["R"]["source_location"](owner,t)
        suffix, = [key for key in PATHS if path.endswith(key)]
        key = suffix,l,c
        return F["field"](ref,"location",table[key],display(key))
    require(k==9,"panic or allocation slot")
    if "18handle_alloc_error" in section.name or "panic_const_mul_overflow" in section.name:
        role,name,(slot,) = Z["Y"]["helper"](p,obj,k,s)
        require(role=="got","independent helper")
    else:
        require("panicking" in section.name,"panic helper")
        slot = Z["H"]["G"]["core_slot"](p,owner,t)
    return F["field"](ref,"GOT",slot,p.got[slot])


def witness(p,compiled):
    options,helpers,panic = set(),{},set()
    for obj,t,raw,refs in compiled.values():
        for ref in refs:
            j,k,a,s = ref
            if k==2:
                owner,d = p.resolve(obj,s)
                if owner.get_section(d["st_shndx"]).name.startswith(".rodata"):
                    val,hits = p.literal(owner,d)
                    if val==OVERFLOW:
                        options.add(tuple(hits))
            if k==4 and s.name!="_Unwind_Resume":
                owner,fn,hits = p.function(obj,s)
                body = owner.get_section(fn["st_shndx"]).data()
                require(len(body)==fn["st_size"] and not fn["st_value"] and len(hits)==5 and
                        all(v not in p.rows for v in hits),"complete outside helpers")
                h = digest(body)
                helpers.setdefault(h,(owner,fn,body,sorted(hits)))
                require(helpers[h][3]==sorted(hits),"common aliases")
            if k==9 and s.name.endswith("9panic_fmt"):
                panic.add(static_link(p,obj,ref,{})["destination"])
    literal_options, = options
    panic_slot, = panic
    require(len(helpers)==2 and len(literal_options)==7,"two helper templates and seven literals")
    labels,calls,_ = S["external_refs"](p.text,p.rows,{v for *_,hits in helpers.values() for v in hits})
    frames = sorted(p.frames)
    sites = []
    for literal in literal_options:
        for q in labels[literal]:
            anchor = frames[bisect_right(frames,q)-1]
            if anchor in p.rows or q+25>p.frames[anchor]:
                continue
            data = read(p.text,q,25)
            if data[:3]!=b"\x48\x8d\x3d" or data[7:10]!=b"\x48\x8d\x15" or data[14:21]!=b"\xbe\x39\0\0\0\xff\x15":
                continue
            loc,slot = [q+j+4+struct.unpack_from("<i",data,j)[0] for j in (10,21)]
            if descriptor(p,loc)==(RAW,35,40) and slot==panic_slot:
                sites.append((q,anchor,literal,loc))
    sites.sort()
    lo,hi = min(p.rows),p.frames[max(p.rows)]
    q1 = bisect_left(sites,(lo,))
    q2 = bisect_left(sites,(hi,))
    require(q1>0 and q2==q1+1 and q2<len(sites),"one gap and two outer anchors")
    witnesses = sites[q1-1:q2+1]
    (literal,loc), = {w[2:] for w in witnesses}
    middle = sites[q1][1]
    require(len({w[1] for w in witnesses})==3 and lo<middle<p.frames[middle]<=hi,"disjoint outside witnesses")
    table = cluster(p,loc)
    require(len(table)==33,"whole vendor descriptor run")
    targets,proofs = {},{}
    for h,(owner,fn,body,hits) in helpers.items():
        links = [static_link(p,owner,f,table) for f in fields(owner,fn)]
        outcomes = []
        for v in hits:
            candidate = bytearray(body)
            for f in links:
                j = f["offset"]
                struct.pack_into("<i",candidate,j,f["destination"]+f["addend"]-v-j)
            target = read(p.text,v,len(body))
            outcomes.append(dict(function=v,predicted=digest(candidate),observed=digest(target),
                                 mismatches=sum(a!=b for a,b in zip(candidate,target,strict=True))))
        v, = [r["function"] for r in outcomes if not r["mismatches"]]
        support = sorted(q for q in calls[v] if middle<=q<=p.frames[middle]-5 and read(p.text,q,1)==b"\xe8")
        require(len(support)=={162:2,286:1}[len(body)],"outside calls to fully linked helper")
        targets[h] = v
        proofs[h] = dict(function=v,one_gap_calls=support,outcomes=outcomes,fields=links)
    evidence = dict(candidates=literal_options,panic_slot=panic_slot,panic=p.got[panic_slot],
                    witnesses=[dict(site=q,function=start,literal=lit,descriptor=dst) for q,start,lit,dst in witnesses],
                    run={display(key):v for key,v in table.items()},outside_helpers=proofs)
    return literal,table,targets,evidence


def compare(args):
    p = S["Placement"](args.deps)
    compiled,identities = sources(p,args)
    require(len(compiled)==19 and len(p.rows)==26 and all(w["compiled"]==w["representative"] for w in identities),
            "census reserve templates")
    elf = p.text.elffile
    syms = elf.get_section_by_name(".dynsym")
    p.imports["memmove"], = [r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                            if r["r_info_type"]==6 and syms.get_symbol(r["r_info_sym"]).name=="memmove"]
    literal,table,targets,inputs = witness(p,compiled)
    predicted = {}
    for v,row in sorted(p.rows.items()):
        obj,t,body,refs = compiled[row["source"]["body_sha256"]]
        links = []
        for ref in refs:
            j,k,a,s = ref
            if k==4 and s.name!="_Unwind_Resume":
                owner,fn,_ = p.function(obj,s)
                h = digest(owner.get_section(fn["st_shndx"]).data())
                out = F["field"](ref,"cleanup",targets[h],h)
            elif k==2 and (owner_d:=p.resolve(obj,s))[0].get_section(owner_d[1]["st_shndx"]).name.startswith(".rodata"):
                data,choices = p.literal(*owner_d)
                if data==OVERFLOW:
                    require(literal in choices,"predicted overflow string")
                    out = F["field"](ref,"overflow",literal,inputs["witnesses"][1]["site"])
                else:
                    require(data==b"\x80"*16,"control group constant")
                    dst, = choices
                    out = F["field"](ref,"literal",dst,data.hex())
            else:
                out = static_link(p,obj,ref,table)
            links.append(out)
        predicted[v] = links,[]
    controls = []
    for v,(links,_) in predicted.items():
        field, = [f for f in links if f["role"]=="overflow"]
        j = field["offset"]
        alt = [struct.pack("<i",dst+field["addend"]-v-j).hex() for dst in inputs["candidates"] if dst!=literal]
        require(read(p.text,v+j,4).hex() not in alt,"all alternate literals rejected")
        controls.append(dict(id=p.rows[v]["id"],alternates=alt))
    inputs.update(controls=controls,baseline_sha256=Z["REGISTRY"],census=CENSUS,lock=LOCK,templates=identities)
    result = Z["X"]["score"](p,compiled,predicted,[],inputs)
    require(len(json.loads(result["linked-comparison.json"])["records"])==26 and
            json.loads(result["partial-comparison.json"])["all_fields"]=={"unresolved":0,"placed":1170,"relocations":1170},
            "complete reserve placements")
    return result


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry",type=Path)
    parser.add_argument("vd",type=Path)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
