"""Link calls into revm precompiles using independently attributed tables."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
J = runpy.run_path(str(PACKET.parent/"RE-002-node115-aurora-modexp-link/rebuild.py"))
P = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-static-bytes-link/rebuild.py"))
M = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-pairing-link/rebuild.py"))
A,K = J["A"],J["K"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
STARTS = (
    0x5bec910,0x5c0f4a0,0x5c0f810,0x5c0fd10,0x5c10150,0x5c10710,0x5c10c20,0x5c15e20,
    0x5c16080,0x5c162b0,0x5c16650,0x5c1b070,0x5c1ede0,0x5c3ae10,0x5c3b150,0x5c3b270,
    0x5c3b440,0x5c3b530,
)


def previous():
    result = {}
    for prefix,path in (("thinlto","thinlto-std-vendor-census"),("vendor","vendor-census")):
        report = PACKET.parent/f"RE-002-node115-{path}/census.json"
        for r in json.loads(report.read_bytes())["records"]:
            va = r["start"]
            if va in STARTS:
                require(va not in result and r["crate"]=="revm-precompile","prior source")
                result[va] = (f"node115-{prefix}-{va:x}",r)
    require(len(result)==len(STARTS),"prior windows")
    return result


def pointer_table(obj,section,symbols,text,relro,slots,by_length,caller):
    # Intersect expected table bases from each independently found method.
    data = section.data()
    require(len(data) in (40,56),"table size")
    methods = []
    bases = None
    for row in obj.get_section_by_name(".rela"+section.name).iter_relocations():
        require(row["r_info_type"]==1 and row["r_addend"]==0,"absolute pointer")
        ref = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        src,callee = P["resolve"](obj,ref,symbols)
        methods.append(callee.name)
        if "promotable_" in callee.name and not any(x in callee.name for x in ("clone","is_unique")):
            continue
        _,hits = A["function_va"](src,callee,caller,text,by_length)
        addrs = set(hits)
        candidates = {k-row["r_offset"] for k,v in slots.items() if v in addrs}
        bases = candidates if bases is None else bases&candidates
    require(len(methods)==(5 if len(data)==40 else 4),"method count")
    options = sorted(v for v in bases if relro["sh_addr"]<=v<=relro["sh_addr"]+relro["sh_size"]-len(data)
                     and read(relro,v,len(data))==data)
    require(options,"no matching table")
    return methods,options


def globals_for(symbols,node,text,rodata,relro,slots,by_length,got,slot_for):
    result,observations = {},{}
    for key in ("interface6CRYPTO","PROMOTABLE_EVEN_VTABLE","PROMOTABLE_ODD_VTABLE",
                "DISCOUNT_TABLE_G1_MSM","DISCOUNT_TABLE_G2_MSM"):
        name, = [s for s in symbols if key in s]
        obj,sym = symbols[name]
        section = obj.get_section(sym["st_shndx"])
        raw = section.data()
        methods = []
        if "VTABLE" in key:
            methods,choices = pointer_table(obj,section,symbols,text,relro,slots,by_length,0)
            address, = choices
        else:
            target = node.get_section_by_name(".data") if key=="interface6CRYPTO" else rodata
            require(len(raw)==(24 if key=="interface6CRYPTO" else 256),"global size")
            data = target.data()
            addrs = []
            i = data.find(raw)
            while i>=0:
                address = target["sh_addr"]+i
                if address%section["sh_addralign"]==0:
                    addrs.append(address)
                i = data.find(raw,i+1)
            choices = sorted({v for k,v in slots.items() if v in addrs and
                              got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]})
            address, = choices
        result[name] = slot_for(address)
        observations[key] = dict(size=len(raw),address=address,got=result[name],methods=methods,
                                 source_sha256=digest(raw))
    return result,observations


def data_address(obj,ref,symbols,ro,base,relro,slots,text,by_length,caller):
    src = obj
    if not isinstance(ref["st_shndx"],int):
        src,ref = symbols[ref.name]
    section = src.get_section(ref["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        if section["sh_size"] in (40,56):
            methods,options = pointer_table(src,section,symbols,text,relro,slots,by_length,caller)
            if section["sh_size"]==56:
                address, = options
                return "MSM iterator vtable",address,options
            require("static_clone" in methods[0],"static bytes methods")
            if obj is src:
                address = min((a for a in options if slots[a]>caller),key=lambda a:slots[a])
            else:
                target, = [k for k in symbols if "PROMOTABLE_EVEN_VTABLE" in k]
                source,table = symbols[target]
                _,peers = pointer_table(source,source.get_section(table["st_shndx"]),symbols,
                                        text,relro,slots,by_length,0)
                anchor, = peers
                address = min(options,key=lambda a:abs(slots[a]-slots[anchor]))
            return "bytes static vtable",address,options
        row, = src.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_offset"]==0 and row["r_info_type"]==1,"source pointer")
        sym = src.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        pos = sym["st_value"]+row["r_addend"]
        ptr,size,line,col = struct.unpack("<QQII",section.data())
        path = src.get_section(sym["st_shndx"]).data()[pos:pos+size]
        tail = path[path.rindex(b"/src/"):]
        require(ptr==0 and path.endswith(b"/revm-precompile-36.0.3"+tail),"source path")
        suffix = b"z_forks/revm-precompile"+tail
        require(ro.count(suffix+b"\0")==1,"target path")
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        record = struct.pack("<QQII",0,end-start,line,col)
        address, = [k for k,v in slots.items() if v==base+start and
                    relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==record]
        return f"{suffix.decode()}:{line}:{col}",address,[address]
    size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
    require(section.name.startswith(".rodata") and size in (32,64),"constant")
    pos = ref["st_value"]
    raw = section.data()[pos:pos+size]
    align = size if size==32 else section["sh_addralign"]
    options = []
    i = ro.find(raw)
    while i>=0 and len(options)<2:
        if (base+i)%align==0:
            options.append(base+i)
        i = ro.find(raw,i+1)
    require(options and (size==32 or len(options)==1),"literal placement")
    return f"{size}-byte constant {digest(raw)}",options[0],options


def compare(deps):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        addr, = [k for k,v in slots.items() if va==v and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return addr
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    symbols,candidates = P["objects"](deps)
    ark = runpy.run_path(str(PACKET.parent/"RE-002-node115-ark-ec-link/rebuild.py"))
    symbols.update(ark["objects"](deps)[0])
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    external.update(J["imports"](node,text,frames,slot_for))
    tables,observations = globals_for(symbols,node,text,rodata,relro,slots,by_length,got,slot_for)
    external.update(tables)
    other = json.loads((M["PACKET"]/"linked-comparison.json").read_bytes())
    require(other["target_sha256"]==TARGET,"pairing digest")
    multi, = [r for r in other["records"] if "13multi_pairing" in r["symbol"]]
    target = int(multi["id"].split("-")[-1],16)
    require(digest(read(text,target,frames[target]-target))==multi["sha256"],"multi_pairing body")
    records,output = [],bytearray()
    for va,(identifier,row) in sorted(previous().items()):
        obj,sym = candidates[row["source_body_sha256"]][0]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va]==row["end"],"FDE extent")
        linked,control,initial = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked placeholder")
            label,hits,first = ref.name,[],None
            if kind==2:
                label,address,hits = data_address(obj,ref,symbols,ro,base,relro,slots,text,by_length,va)
                if label=="bytes static vtable":
                    first = min((a for a in hits if slots[a]>va),key=lambda a:slots[a])
            elif label in external:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"external type")
                address = external[label]
            elif "13multi_pairing" in label:
                require(kind==4 and "ark_ec7pairing7Pairing" in label,"multi_pairing reference")
                address = target
            else:
                require(kind in (4,9),"field type")
                src,callee = P["resolve"](obj,ref,symbols)
                label = callee.name
                address,hits = A["function_va"](src,callee,va,text,by_length)
                if kind==9:
                    if "8grow_one" in label:
                        first = slot_for(address)
                        address, = [h for h in hits if 0x5be0000<=h<0x5c40000]
                    address = slot_for(address)
                    hits = []
            other = next((v for v in hits if v!=address),address+8)
            for dest,choice in ((linked,address),(control,other),(initial,first or address)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=M["symbol_label"](label),
                               destination=address,initial_destination=first or address,
                               control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"target digest")
        require(native==linked and native!=control,f"comparison at {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=M["symbol_label"](sym.name),
                            offset=len(output),length=len(raw),sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            initial_mismatches=sum(a!=b for a,b in zip(initial,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,lock_sha256=digest((PACKET.parent/A["LOCK"]).read_bytes()),
                  globals=observations,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.deps).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
