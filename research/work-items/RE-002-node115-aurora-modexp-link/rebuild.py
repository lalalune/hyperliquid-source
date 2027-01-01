"""Resolve aurora-engine-modexp and ark-ff find_naf from the locked sv2 objects."""
import argparse
from collections import Counter, defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent/"RE-002-node115-k256-link/rebuild.py"))
A = K["P"]["ARK"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
LOW,HIGH = 0x145e670,0x14622b4


def objects(deps):
    symbols,candidates = {},defaultdict(list)
    for crate in ("ark_ff","aurora_engine_modexp","alloc"):
        paths = sorted(deps.glob(f"thinlto_sv2-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
        require(paths,"missing "+crate)
        for path in paths:
            obj = ELFFile(BytesIO(path.read_bytes()))
            obj.filename = path.name
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if not sym.name or not isinstance(sym["st_shndx"],int):
                    continue
                symbols[sym.name] = (obj,sym)
                if sym["st_info"]["type"]=="STT_FUNC":
                    raw = obj.get_section(sym["st_shndx"]).data()
                    require(sym["st_value"]==0 and sym["st_size"]==len(raw),"source extent")
                    candidates[digest(raw)].append((obj,sym))
    return symbols,candidates


def previous():
    old = {}
    for prefix,path in (("thinlto","thinlto-std-vendor-census"),("ovf-vendor","vendor-overflow-census")):
        report = PACKET.parent/f"RE-002-node115-{path}/census.json"
        for r in json.loads(report.read_bytes())["records"]:
            va = r["start"]
            if LOW<=va<HIGH and r["crate"] in ("ark-ff","aurora-engine-modexp"):
                old[va] = (f"node115-{prefix}-{va:x}",r)
    require(len(old)==12,"previous windows")
    return old


def imports(node,text,frames,slot_for):
    result = {}
    for path in ("std-census","native-libs-wave3-tls-census"):
        report = PACKET.parent/f"RE-002-node115-{path}/census.json"
        for r in json.loads(report.read_bytes())["records"]:
            sym = r["symbol"]
            if not sym.endswith(("panic_const_rem_by_zero","panic_const_div_by_zero","__udivti3",
                                 "__umodti3","alloc7raw_vec12handle_error","_rjem_malloc",
                                 "_rjem_calloc","_rjem_sdallocx")):
                continue
            key = next((k for k in ("__udivti3","__umodti3") if sym.endswith(k)),sym)
            body = read(text,r["start"],r["end"]-r["start"])
            require(frames[r["start"]]==r["end"] and digest(body)==r["target_body_sha256"],"named helper")
            require(key not in result,"ambiguous helper")
            result[key] = slot_for(r["start"])
    require(len(result)==8,"named helpers")
    dyn,plt = node.get_section_by_name(".dynsym"),node.get_section_by_name(".plt")
    for row in node.get_section_by_name(".rela.dyn").iter_relocations():
        if row["r_info_type"]==6:
            name = dyn.get_symbol(row["r_info_sym"]).name
            if name in ("memcpy","memset"):
                result[name] = row["r_offset"]
    slot, = [r["r_offset"] for r in node.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_info_type"]==7 and dyn.get_symbol(r["r_info_sym"]).name=="_Unwind_Resume"]
    result["_Unwind_Resume"], = [va for va in range(plt["sh_addr"],plt["sh_addr"]+plt["sh_size"],16)
                                 if read(plt,va,6)==b"\xff\x25"+struct.pack("<i",slot-va-6)]
    return result


def shift_panic(fmt,ro,base,text,by_length,slot_for):
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = Path(libdir).glob("libcore-*.rlib")
    require(digest(core.read_bytes())==K["P"]["CORE"],"sysroot")
    obj,sym = next((obj,sym) for _,obj in K["archive_objects"](core)
                   for sym in obj.get_section_by_name(".symtab").iter_symbols()
                   if isinstance(sym["st_shndx"],int) and sym.name.endswith("panic_const_shl_overflow"))
    raw = obj.get_section(sym["st_shndx"]).data()
    refs = fields(obj,sym)
    require([r[1] for r in refs]==[2,9] and refs[1][3].name.endswith("9panic_fmt"),"panic fields")
    value = obj.get_section(refs[0][3]["st_shndx"]).data()
    require(ro.count(value)==1,"shift overflow message")
    hits = []
    for va in by_length[len(raw)]:
        linked = bytearray(raw)
        for (off,_,a,_),dest in zip(refs,(base+ro.index(value),fmt),strict=True):
            struct.pack_into("<i",linked,off,dest+a-va-off)
        if linked==read(text,va,len(raw)):
            hits.append(va)
    hit, = hits
    return {sym.name:slot_for(hit)}


def pooled_zero(text,ro,base):
    # Rank the naturally aligned eight-byte zero objects by references
    # from unrelated code. No measured instruction is in the search range.
    start = 0x1480000
    data = read(text,start,text["sh_addr"]+text["sh_size"]-start)
    counts = Counter()
    for opcode in (b"\x48\x8d",b"\x4c\x8d"):
        i = data.find(opcode)
        while 0<=i<=len(data)-7:
            if data[i+2]&0xc7==5:
                va = start+i+7+struct.unpack_from("<i",data,i+3)[0]
                if va%8==0 and base<=va<=base+len(ro)-8 and ro[va-base:va-base+8]==bytes(8):
                    counts[va] += 1
            i = data.find(opcode,i+1)
    first,second = counts.most_common(2)
    require(first[1]>second[1],"pooled zero ambiguity")
    return [first,second]


def data_ref(obj,sym,symbols,ro,base,relro,slots,zeros):
    if not isinstance(sym["st_shndx"],int):
        obj,sym = symbols[sym.name]
    section = obj.get_section(sym["st_shndx"])
    if section.name==".rodata.cst8":
        require(section.data()[sym["st_value"]:sym["st_value"]+8]==bytes(8),"zero source")
        off = ro.index(bytes(8))
        while (base+off)%8:
            off = ro.index(bytes(8),off+1)
        return "pooled zero",zeros[0][0],base+off
    require(section.name.startswith(".data.rel.ro"),"constant section")
    entry, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(entry["r_offset"]==0 and entry["r_info_type"]==1,"source pointer")
    sym = obj.get_section_by_name(".symtab").get_symbol(entry["r_info_sym"])
    pos = sym["st_value"]+entry["r_addend"]
    ptr,size,line,col = struct.unpack("<QQII",section.data())
    path = obj.get_section(sym["st_shndx"]).data()[pos:pos+size]
    tail = path[path.rindex(b"/src/"):]
    require(ptr==0 and path.endswith(b"/aurora-engine-modexp-1.2.0"+tail),"source path")
    suffix = b"/z_vendor/aurora-engine-modexp"+tail
    require(ro.count(suffix+b"\0")==1,"target source path")
    end = ro.index(suffix+b"\0")+len(suffix)
    start = ro.rindex(b"\0",0,end)+1
    record = struct.pack("<QQII",0,end-start,line,col)
    va, = [k for k,v in slots.items() if v==base+start and
           relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==record]
    return f"{suffix.decode()}:{line}:{col}",va,va+24


def compare(deps):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        address, = [k for k,v in slots.items() if va==v and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return address
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    symbols,candidates = objects(deps)
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    external.update(imports(node,text,frames,slot_for))
    fmt, = [v for name,v in external.items() if name.endswith("9panic_fmt")]
    external.update(shift_panic(fmt,ro,base,text,by_length,slot_for))
    zeros = pooled_zero(text,ro,base)
    records,output = [],bytearray()
    for va,(identifier,row) in sorted(previous().items()):
        obj,sym = candidates[row["source_body_sha256"]][0]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va]==row["end"],"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"source placeholder")
            label = ref.name
            if kind==2:
                label,address,other = data_ref(obj,ref,symbols,ro,base,relro,slots,zeros)
            elif label in external:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"import kind")
                address = external[label]
                other = address+8
            else:
                require(kind in (4,9),"field type")
                src,callee = obj,ref
                if not isinstance(ref["st_shndx"],int):
                    src,callee = symbols[ref.name]
                elif not ref.name:
                    label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    callee, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==label]
                address,hits = A["function_va"](src,callee,va,text,by_length)
                if kind==9:
                    address = slot_for(address)
                other = address+8
            for dest,choice in ((linked,address),(control,other),(first,other if label=="pooled zero" else address)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=address,
                               control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"target digest")
        require(native==linked and native!=control,f"comparison at {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=sym.name,offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,lock_sha256=digest((PACKET.parent/A["LOCK"]).read_bytes()),
                  pooled_zero_reference_counts=zeros,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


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
