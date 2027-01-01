"""Link BLAKE3 Rust wrappers, portable code and error formatting helpers."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
E = runpy.run_path(str(PACKET.parent/"RE-002-node115-ecdsa-link/rebuild.py"))
A,K,P,J,R = (E[n] for n in ("A","K","P","J","R"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields,symbol_label = A["source_fields"],E["symbol_label"]
TLS = "RE-002-node115-rust-tls-runtime-census"
THIN = "RE-002-node115-thinlto-std-vendor-census"
LOW,HIGH = 0x1609ab0,0x160e200
STARTS = (0x1609ab0,0x1609e70,0x1609f60,0x160a100,0x160a860,0x160ab60,0x160b0e0,0x160bcd0,
          0x160bdc0,0x160bee0,0x160bf70,0x160c1b0,0x160de30,0x160e0b0)


def sources(deps,rlibs):
    objects = [(f.name,ELFFile(BytesIO(f.read_bytes()))) for crate in ("blake3","std_detect")
               for f in sorted(deps.glob(f"thinlto_sv1-*.{crate}-*.rcgu.o.rcgu.o"))]
    archive, = rlibs.glob("libblake3-*.rlib")
    objects.extend(K["archive_objects"](archive))
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = Path(libdir).glob("libcore-*.rlib")
    require(digest(core.read_bytes())==K["P"]["CORE"],"core archive")
    objects.extend(K["archive_objects"](core))
    defs,candidates = {},defaultdict(list)
    for name,obj in objects:
        obj.filename = name
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"],int):
                defs[sym.name] = (obj,sym)
                if sym["st_info"]["type"]=="STT_FUNC" and "blake3-" in name:
                    raw = obj.get_section(sym["st_shndx"]).data()
                    require(sym["st_value"]==0 and sym["st_size"]==len(raw),"source section")
                    candidates[digest(raw)].append((obj,sym))
    result = {}
    for prefix,path in (("ovf-vendor","RE-002-node115-vendor-overflow-census"),("thinlto",THIN),
                        ("rust-tls-rt-vendored-crates",TLS)):
        report = json.loads((PACKET.parent/path/"census.json").read_bytes())
        for row in report["records"]:
            va = row["start"]
            if va in STARTS:
                require(row["crate"]=="blake3" and va not in result,"prior records")
                obj,sym = candidates[row["source_body_sha256"]][0]
                result[va] = (f"node115-{prefix}-{va:x}",obj,sym,row)
            elif row["symbol"].endswith("5cache21detect_and_initialize") and path==THIN:
                detect = row
    require(len(result)==14,"prior windows")
    return result,defs,detect


def assembly(text,slot_for):
    prev = PACKET.parent/"RE-002-node115-native-dependency-recovery"
    report = json.loads((prev/"linked-comparison.json").read_bytes())
    require(report["target_sha256"]==TARGET,"assembly identity")
    linked = (prev/"linked-code.bin").read_bytes()
    got = {}
    for row in report["records"]:
        va,length = row["start"],row["end"]-row["start"]
        code = linked[row["offset"]:row["offset"]+length]
        require(digest(code)==row["sha256"] and read(text,va,length)==code,"assembly match")
        got[row["symbol"]] = slot_for(va)
    return got


def cpu(row,defs,slot_for,got,text,by_length):
    obj,sym = defs[row["symbol"]]
    va,hits = A["function_va"](obj,sym,0,text,by_length)
    require(hits==[row["start"]] and digest(read(text,va,sym["st_size"]))==row["target_body_sha256"],
            "separate std_detect helper")
    off,kind,a,ref = next(f for f in fields(obj,sym) if f[-1].name.endswith("5cache5CACHE"))
    require(kind==9 and len([f for f in fields(obj,sym) if f[1]==9])==1,"CACHE field")
    # This sole pointer is read from the separate, uncredited standard library
    # helper after verifying it against both its object and its census hash.
    slot = va+off-a+struct.unpack("<i",read(text,va+off,4))[0]
    require(slot in got and slot_for(got[slot])==slot,"CACHE GOT")
    return {ref.name:slot,sym.name:slot_for(va)}


def jump(obj,sym,va,sec,ro,base):
    targets = []
    for row in obj.get_section_by_name(".rela"+sec.name).iter_relocations():
        ref = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        require(row["r_info_type"]==2 and row["r_offset"]==4*len(targets) and
                ref["st_shndx"]==sym["st_shndx"] and ref["st_value"]==0,"jump entry")
        delta = row["r_addend"]-row["r_offset"]
        require(0<=delta<sym["st_size"],"local branch")
        targets.append(va+delta)
    require(sec.data()==bytes(len(targets)*4),"compiled branch table")
    matches = []
    for i,(v,) in enumerate(struct.iter_unpack("<i",ro[:len(ro)//4*4])):
        at = base+4*i
        if at+v==targets[0] and ro[i*4:i*4+len(targets)*4]==b"".join(struct.pack("<i",q-at) for q in targets):
            matches.append(at)
    address, = matches
    return address,targets


def shared_literals(obj,ro,base):
    strings = [s.data() for s in obj.iter_sections() if s.name.startswith(".rodata.")]
    split, = [s for s in strings if len(s)==9 and s.startswith(b"mid")]
    unwrap, = [s for s in strings if len(s)==43 and s.startswith(b"called")]
    sizes, = [s for s in strings if len(s)==40 and s!=bytes(40)]
    run = split+unwrap
    choices = []
    i = ro.find(run)
    while i>=0:
        end = (i+len(run)+7)&~7
        if ro[end:end+40]==sizes:
            choices.append(base+i)
        i = ro.find(run,i+1)
    first, = choices
    return {split:first,unwrap:first+len(split),sizes:base+ro.index(sizes)}


def helpers(entries,defs,slots,relro,text,by_length):
    unit = entries[0x160a100][1]
    refs = {}
    for _,obj,sym,_ in entries.values():
        if obj is not unit:
            continue
        for _,kind,_,ref in fields(obj,sym):
            if kind==2 and isinstance(ref["st_shndx"],int):
                section = obj.get_section(ref["st_shndx"])
                if section.name.startswith(".data.rel.ro") and section["sh_size"]==32:
                    refs[ref["st_shndx"]] = section
    require(len(refs)==2,"two arrayvec vtables")
    tables = {}
    for order,(idx,section) in enumerate(sorted(refs.items())):
        row, = unit.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_info_type"]==1 and row["r_addend"]==0 and row["r_offset"]==24,"debug pointer")
        ref = unit.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        obj,sym = P["resolve"](unit,ref,defs)
        require("CapacityError" in sym.name,"arrayvec method")
        _,hits = A["function_va"](obj,sym,0,text,by_length)
        choices = sorted(k-24 for k,v in slots.items() if v in hits and
                         relro["sh_addr"]<=k-24<=relro["sh_addr"]+relro["sh_size"]-32 and
                         read(relro,k-24,32)==section.data())
        require(len(choices)==2 and choices[0]+32==choices[1],"adjacent tables")
        tables[idx] = (choices[order],choices)
    require(len(set(v[0] for v in tables.values()))==2,"distinct vtables")
    local = sorted(v for v in hits if LOW<=v<HIGH)
    require(len(local)==2 and all(slots[p+24]==local[0] for p,_ in tables.values()),"local Debug copies")
    # The second Debug copy belongs to the 32-byte array in the non-LTO build.
    _,archive,merge,_ = entries[0x160b0e0]
    alt, = [archive.get_section(s["st_shndx"]) for _,k,_,s in fields(archive,merge)
            if k==2 and isinstance(s["st_shndx"],int) and
            archive.get_section(s["st_shndx"]).name.startswith(".data.rel.ro") and
            archive.get_section(s["st_shndx"])["sh_size"]==32]
    addr = min(t[0] for t in tables.values())-32
    require(slots[addr+24]==local[1] and read(relro,addr,32)==alt.data(),"32-byte capacity table")
    head, = archive.get_section_by_name(".rela"+alt.name).iter_relocations()
    method = archive.get_section_by_name(".symtab").get_symbol(head["r_info_sym"])
    owner,other = P["resolve"](archive,method,defs)
    require("CapacityError" in other.name,"array variant")
    helper = next(v for v in fields(obj,sym) if v[1]==2 and
                  obj.get_section(v[3]["st_shndx"]).name.startswith(".text."))
    source,display = P["resolve"](obj,helper[3],defs)
    _,possible = A["function_va"](source,display,0,text,by_length)
    chosen, = [v for v in possible if LOW<=v<HIGH]
    extras = [(local[0],obj,sym),(local[1],owner,other),(chosen,source,display)]
    for va,o,s in extras:
        require(va not in entries,"new helper")
        entries[va] = (f"node115-blake3-rust-{va:x}",o,s,None)
    return tables,addr,chosen


def occurrences(raw,ro,base):
    require(raw,"empty data")
    options = []
    i = ro.find(raw)
    while i>=0:
        options.append(base+i)
        i = ro.find(raw,i+1)
    return options


def source_location(obj,sym,ro,base,slots,relro):
    path,line,column = R["source_location"](obj,sym)
    tail = path[path.rindex(b"/src/"):]
    require(path.endswith(b"blake3-1.7.0"+tail),"source file")
    suffix = b"/z_vendor/blake3"+tail
    require(ro.count(suffix+b"\0")==1,"vendor path")
    end = ro.index(suffix+b"\0")+len(suffix)
    start = ro.rindex(b"\0",0,end)+1
    raw = struct.pack("<QQII",0,end-start,line,column)
    address, = [k for k,v in slots.items() if v==base+start and
                relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==raw]
    return f"{suffix.decode()}:{line}:{column}",address


def capacity(owner,section,ro,base,slots,relro):
    row, = owner.get_section_by_name(".rela"+section.name).iter_relocations()
    ref = owner.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
    start = ref["st_value"]+row["r_addend"]
    pointer,size = struct.unpack("<QQ",section.data())
    literal = owner.get_section(ref["st_shndx"]).data()[start:start+size]
    require(pointer==0 and literal==b"insufficient capacity","capacity literal")
    hits = occurrences(literal,ro,base)
    addresses = sorted(k for k,v in slots.items() if v in hits and
                       relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-16 and
                       read(relro,k,16)==section.data())
    require(len(addresses)==2,"capacity copies")
    return addresses


def compare(deps,rlibs):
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
    external.update(A["import_slots"](node,slots,text))
    entries,defs,detect = sources(deps,rlibs)
    native_bindings = assembly(text,slot_for)
    external.update(native_bindings)
    cache = cpu(detect,defs,slot_for,got_entries,text,by_length)
    external.update(cache)
    shared = shared_literals(entries[0x160a100][1],ro,base)
    tables,alt,display = helpers(entries,defs,slots,relro,text,by_length)
    records,output = [],bytearray()
    for va,(identifier,obj,sym,prior) in sorted(entries.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va],"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked field")
            label,choices,branch = ref.name,[],[]
            if kind==2:
                owner,src = (obj,ref) if isinstance(ref["st_shndx"],int) else defs[ref.name]
                sec = owner.get_section(src["st_shndx"])
                if sec.name.startswith(".rodata._Z"):
                    label = "jump table"
                    address,branch = jump(obj,sym,va,sec,ro,base)
                elif sec.name.startswith(".rodata"):
                    size = src["st_size"] or sec["sh_entsize"] or sec["sh_size"]
                    value = sec.data()[src["st_value"]:src["st_value"]+size]
                    choices = occurrences(value,ro,base)
                    label = f"{len(value)}-byte literal {digest(value)}"
                    if value in shared:
                        address = shared[value]
                    else:
                        address, = choices
                elif sec.name.startswith(".text."):
                    label,address = "local Display",display
                else:
                    require(sec.name.startswith(".data.rel.ro"),"data")
                    if sec["sh_size"]==24:
                        label,address = source_location(owner,src,ro,base,slots,relro)
                    elif sec["sh_size"]==16:
                        label = "capacity text"
                        choices = capacity(owner,sec,ro,base,slots,relro)
                        address = min(choices,key=lambda k:abs(k-alt))
                    else:
                        require(sec["sh_size"]==32,"table")
                        label = "arrayvec Debug"
                        if va==0x160b0e0:
                            address = alt
                        else:
                            address,choices = tables[src["st_shndx"]]
            elif label in external:
                require(kind==9,"import type")
                address = external[label]
            else:
                require(kind in (4,9),"code field")
                owner,callee = P["resolve"](obj,ref,defs)
                label = callee.name
                address,choices = A["function_va"](owner,callee,va,text,by_length)
                if kind==9:
                    address = slot_for(address)
                    choices = []
            other = next((k for k in choices if k!=address),address+8)
            for dest,value in ((linked,address),(first,choices[0] if choices else address),(control,other)):
                struct.pack_into("<i",dest,off,value+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,name=symbol_label(label),addend=addend,
                               destination=address,placements=choices,control_destination=other,targets=branch))
        native = read(text,va,len(raw))
        if prior:
            require(digest(native)==prior["target_body_sha256"] and frames[va]==prior["end"],"prior target")
        require(native==linked and native!=control,f"raw comparison {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=symbol_label(sym.name),
                            offset=len(output),length=len(raw),sha256=digest(linked),unlinked_sha256=digest(raw),
                            previously_registered=bool(prior),before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in
             (THIN+"/sv1/Cargo.lock",TLS+"/rt_rlib_tls_ovf/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,native=native_bindings,cache=cache,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("rlibs",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.deps,args.rlibs).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
