"""Link SHA-256/512 dispatch, CPU helpers, a digest finalizer and two HMAC callers."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
E = runpy.run_path(str(PACKET.parent/"RE-002-node115-ecdsa-link/rebuild.py"))
A,K,P,J,R = (E[n] for n in ("A","K","P","J","R"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields,symbol_label = A["source_fields"],E["symbol_label"]
CALLERS = (0x159eb70,0x15b40a0,0x15b4550)
CPU_CRATE = "cpufeatures-0.2.12.crate"
CPU_HASH = "53fe5e26ff1b7aef8bca9c6080520cfb8d9333c7568e1829cef191a9723e5504"
SHA_LOCK = "6f60e232ddd0ad1905a80154a8fef8b6fcada973c76265b593f255e7dfd07050"


def check_inputs(lock,wave_lock):
    require(digest((PACKET/CPU_CRATE).read_bytes())==CPU_HASH,"cpufeatures archive")
    original = (PACKET.parent/A["LOCK"]).read_bytes()
    updated = lock.read_bytes()
    require(digest(updated)==SHA_LOCK,"scratch lock")
    parsed = tomllib.loads(updated.decode())
    cpu, = [p for p in parsed["package"] if p["name"]=="cpufeatures" and p["version"]=="0.2.12"]
    sha, = [p for p in parsed["package"] if p["name"]=="sha2" and p["version"]=="0.10.9"]
    require(cpu["checksum"]==CPU_HASH and "cpufeatures 0.2.12" in sha["dependencies"],"locked source")
    single = wave_lock.read_bytes()
    require(digest(single)=="600b8ab4daed0f105ae637a9fdc0a570a53b9c06a206c3072320f5dab66b142a","scratch wave3 lock")
    packages = tomllib.loads(single.decode())["package"]
    require(cpu in packages and sha in packages,"common SHA versions")
    return dict(scratch_wave3=digest(single),original_sv2=digest(original),scratch_sv2=digest(updated),cpufeatures=CPU_HASH,
                sha2=sha["checksum"],wave3=digest((PACKET.parent/R["W3"]/"w3_revm41/Cargo.lock").read_bytes()))


def callers(wave3,legacy):
    symbols,candidates = E["objects"](wave3,"thinlto_w3_revm41")
    archive = sorted(wave3.glob("thinlto_w3_revm41-*.sha2-*.rcgu.o.rcgu.o"))
    require(archive,"wave 3 SHA")
    for file in archive:
        obj = ELFFile(BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"],int):
                symbols[sym.name] = (obj,sym)
    rows = {}
    report = json.loads((PACKET.parent/R["W3"]/"census.json").read_bytes())
    for row in report["records"]:
        va = row["start"]
        if va in CALLERS:
            obj,sym = candidates[row["source_body_sha256"]][0]
            require(row["crate"] in ("digest","hmac") and va not in rows,"caller")
            rows[va] = (f"node115-w3-thinlto-vendored-crates-{va:x}",obj,sym,row)
    require(len(rows)==3,"prior callers")
    name, = {s.name for _,obj,sym,_ in rows.values() for _,_,_,s in fields(obj,sym) if "11compress256" in s.name}
    obj,sym = symbols[name]
    baseline = obj.get_section(sym["st_shndx"]).data()
    require(len(baseline)==(11391 if legacy else 11254),"previous candidate length")
    return rows,symbols,name,dict(length=len(baseline),sha256=digest(baseline),symbol=name)


def sha_objects(deps,legacy):
    if legacy:
        for path in sorted(deps.glob("thinlto_w3_revm41-*.sha2-*.rcgu.o.rcgu.o")):
            yield path.name,ELFFile(BytesIO(path.read_bytes()))
    else:
        lib, = sorted(deps.glob("libsha2-*.rlib"))
        yield from K["archive_objects"](lib)


def sha_sources(deps,text,by_length,legacy):
    symbols,functions = {},{}
    for member,obj in sha_objects(deps,legacy):
        obj.filename = member
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym.name or not isinstance(sym["st_shndx"],int):
                continue
            symbols[sym.name] = (obj,sym)
            if sym["st_info"]["type"]=="STT_FUNC":
                functions[sym.name] = (obj,sym)
    entries = {}
    def place(obj,sym,va):
        require(va not in entries and sym["st_value"]==0 and sym["st_size"]==obj.get_section(sym["st_shndx"])["sh_size"],
                "unique SHA section")
        entries[va] = (f"node115-sha2-dispatch-{va:x}",obj,sym,None)
    for key in ("sha25611compress256","sha5123x868compress","shani_cpuid8init_get5cpuid",
                "shani_cpuid8init_get11cpuid_count","avx2_cpuid8init_get5cpuid","avx2_cpuid8init_get11cpuid_count"):
        (obj,sym), = [v for k,v in functions.items() if key in k]
        address,hits = A["function_va"](obj,sym,0,text,by_length)
        require(hits==[address],"ambiguous SHA source")
        place(obj,sym,address)
    dispatch = sorted(va for va,(_,obj,sym,_) in entries.items() if "compress" in sym.name)
    require(len(dispatch)==2,"dispatchers")
    probes = {}
    for va in dispatch:
        _,obj,sym,_ = entries[va]
        references = [s for _,kind,_,s in fields(obj,sym) if kind==4]
        targets = [P["resolve"](obj,s,symbols) for s in references]
        key, = {s.name for _,s in targets if "__xgetbv" in s.name}
        helper,src = symbols[key]
        _,hits = A["function_va"](helper,src,va,text,by_length)
        before = max(k for k in hits if k<va)
        anchor = va
        if "sha512" in sym.name:
            avx = {t.name for _,t in targets if "sha512_compress_x86_64_avx2" in t.name}
            key_avx, = avx
            anchor,positions = A["function_va"](*functions[key_avx],va,text,by_length)
            require(positions==[anchor] and anchor<va,"AVX2 anchor")
        require(before+16==anchor,"adjacent CPU check")
        probes[key] = dict(candidates=hits,chosen=before)
        place(helper,src,before)
    require(len(entries)==8,"SHA helpers")
    return entries,symbols,dispatch,probes


def storage(entries,dispatch,symbols,data):
    # The two dispatch functions use one one-byte CPU cache each. They appear
    # next to each other in .data, in ascending dispatcher address order.
    flags = []
    for va in dispatch:
        _,obj,sym,_ = entries[va]
        caches = []
        for _,kind,_,ref in fields(obj,sym):
            if kind!=2:
                continue
            owner,target = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
            section = owner.get_section(target["st_shndx"])
            require("cpuid7STORAGE" in section.name and section["sh_addralign"]==1 and
                    target["st_value"]==0,"CPU byte")
            caches.append(section.data())
        value, = set(caches)
        require(value==bytes([255]),"initial CPU state")
        flags.append(value)
    run = b"".join(flags)
    match, = re.finditer(b"(?<!\xff)"+run+b"(?!\xff)",data.data())
    start = data["sh_addr"]+match.start()
    return {va:start+i for i,va in enumerate(dispatch)}


def caller_data(obj,ref,symbols,ro,base,relro,slots):
    owner,src = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
    section = owner.get_section(src["st_shndx"])
    if section.name.startswith(".rodata"):
        raw = section.data()[src["st_value"]:src["st_value"]+src["st_size"]]
        require(len(raw)==32,"SHA-256 IV")
        hits = []
        pos = ro.find(raw)
        while pos>=0:
            if (base+pos)%32==0:
                hits.append(base+pos)
            pos = ro.find(raw,pos+1)
        require(len(hits)==1,"aligned SHA-256 IV")
        return "SHA-256 initial state",hits
    path,line,col = R["source_location"](owner,src)
    require(path.endswith(b"sha2-0.10.9/src/core_api.rs"),"source path")
    suffix = b"/z_vendor/sha2/src/core_api.rs"
    require(ro.count(suffix+b"\0")==1,"target path")
    end = ro.index(suffix+b"\0")+len(suffix)
    start = ro.rindex(b"\0",0,end)+1
    record = struct.pack("<QQII",0,end-start,line,col)
    choices = sorted(k for k,v in slots.items() if v==base+start and
                     relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==record)
    require(len(choices)==2,"two copies of the panic location")
    return f"{suffix.decode()}:{line}:{col}",choices


def link(wave3,deps,legacy):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    got_entries = {k:v for k,v in slots.items() if got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]}
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    def slot_for(va):
        addr, = [k for k,v in got_entries.items() if va==v]
        return addr
    external,subtle = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(J["imports"](node,text,frames,slot_for))
    entries,symbols,dispatch,probes = sha_sources(deps,text,by_length,legacy)
    locations = storage(entries,dispatch,symbols,node.get_section_by_name(".data"))
    original,ordinary,compress,baseline = callers(wave3,legacy)
    if not legacy:
        require(baseline["length"] not in by_length,"initial negative")
    entries.update(original)
    names = {sym.name:va for va,(_,obj,sym,_) in entries.items()}
    target, = [va for name,va in names.items() if "11compress256" in name]
    require(frames[target]-target==11391,"SHA-256 extent")
    if legacy:
        require(names[compress]==target,"one build supplies callers and compression")
    records,output = [],bytearray()
    for va,(identifier,obj,sym,old) in sorted(entries.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va],"FDE extent")
        linked,control,reversed_flags = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"source placeholder")
            label,choices,reverse = ref.name,[],None
            if kind==2 and va in locations:
                label = "CPU state"
                address = locations[va]
                choices = list(locations.values())
                reverse, = [v for v in choices if v!=address]
            elif kind==2:
                label,choices = caller_data(obj,ref,ordinary,ro,base,relro,slots)
                address = choices[0]
            elif kind==9:
                address = slot_for(target) if ref.name==compress else external[ref.name]
            else:
                require(kind==4,"direct reference")
                owner,callee = P["resolve"](obj,ref,ordinary if old else symbols)
                label = callee.name
                if label in names:
                    address = names[label]
                else:
                    address,choices = A["function_va"](owner,callee,va,text,by_length)
                    require(choices==[address],"unique SHA implementation")
                if label in probes:
                    choices = probes[label]["candidates"]
            other = next((p for p in choices if p!=address),address+8)
            for dest,value in ((linked,address),(control,other),(reversed_flags,reverse or address)):
                struct.pack_into("<i",dest,off,value+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=symbol_label(label),
                               destination=address,placements=choices,control_destination=other))
        if not relocs:
            control[0] ^= 1
        native = read(text,va,len(raw))
        if old:
            require(digest(native)==old["target_body_sha256"] and va+len(raw)==old["end"],"prior window")
        require(native==linked and native!=control,f"raw comparison {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=symbol_label(sym.name),
                            offset=len(output),length=len(raw),sha256=digest(linked),unlinked_sha256=digest(raw),
                            previously_registered=bool(old),before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            reversed_flags_mismatches=sum(a!=b for a,b in zip(reversed_flags,native)),fields=relocs))
        output.extend(linked)
    return bytes(output),records,baseline,locations


def compare(wave3,deps,lock,single,wave_lock):
    inputs = check_inputs(lock,wave_lock)
    output,records,helper,locations = link(single,single,True)
    split,alternate,baseline,other_locations = link(wave3,deps,False)
    require(output==split and locations==other_locations,"independent linked sections")
    for row,other in zip(records,alternate,strict=True):
        for key in ("id","unlinked_sha256","sha256","length","offset"):
            require(row[key]==other[key],"cross-build "+key)
        require([f["destination"] for f in row["fields"]]==[f["destination"] for f in other["fields"]],
                "cross-build field destinations")
        row["alternate_member"] = other["member"]
        row["alternate_symbol"] = other["symbol"]
    report = dict(target_sha256=TARGET,inputs=inputs,initial_sha256_helper=baseline,sha256_helper=helper,
                  storage={f"{va:x}":addr for va,addr in locations.items()},records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wave3",type=Path)
    parser.add_argument("sha",type=Path)
    parser.add_argument("lock",type=Path)
    parser.add_argument("single",type=Path)
    parser.add_argument("wave_lock",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.wave3,args.sha,args.lock,args.single,args.wave_lock).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
