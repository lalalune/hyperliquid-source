"""Replay the remaining BN254 group and field placements from locked sv2 builds."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent/"RE-002-node115-k256-link/rebuild.py"))
A = K["P"]["ARK"]
ROOT, TARGET = A["ROOT"], A["TARGET"]
read, digest, require = A["read"], A["digest"], A["require"]
fields = A["source_fields"]
STARTS = (
    0x14575d0, 0x1458470, 0x1459cc0, 0x145c700, 0x145ce70, 0x145df00,
    0x5be9230, 0x5be9540, 0x5beaa10, 0x5bedbd0, 0x5bee7d0, 0x5beef60,
    0x5bf4430, 0x5c04dd0, 0x5c30450, 0x5c30840, 0x5c39e30,
)


def prior():
    result = {}
    for prefix,path in (("w2-thinlto",A["WAVE"]), ("zforks-w2-vendored-crates",A["FORKS"]),
                        ("vendor","RE-002-node115-vendor-census/census.json")):
        for row in json.loads((PACKET.parent/path).read_bytes())["records"]:
            va = row["start"]
            if va in STARTS:
                require(va not in result,"ambiguous source")
                result[va] = (f"node115-{prefix}-{va:x}",row)
    require(len(result)==len(STARTS),"prior windows")
    return result


def objects(deps):
    symbols, candidates = {}, defaultdict(list)
    for crate in ("ark_bn254","revm_precompile"):
        paths = sorted(deps.glob(f"thinlto_sv2-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
        require(paths,"missing compiled "+crate)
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
                    candidates[digest(raw)].append((obj,sym,raw))
    return symbols, candidates


def locations(obj,section,ro,base,relro,slots):
    row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(row["r_offset"]==0 and row["r_info_type"]==1,"source pointer")
    sym = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
    pos = sym["st_value"]+row["r_addend"]
    ptr,size,line,col = struct.unpack("<QQII",section.data())
    require(ptr==0,"pointer placeholder")
    origin = obj.get_section(sym["st_shndx"]).data()[pos:pos+size]
    if origin==b"failed to write whole buffer":
        pointers = set()
        off = ro.find(origin)
        while off>=0:
            pointers.add(base+off)
            off = ro.find(origin,off+1)
        label = origin.decode()
    else:
        tail = origin[origin.rindex(b"/src/"):]
        crate = origin[:-len(tail)].split(b"/")[-1]
        require(crate in [b"ark-bn254-0.5.0",b"ark-ff-0.5.0",b"ark-ec-0.5.0"],"source path")
        suffix, = [b"/z_vendor/"+name+tail for name in (crate,crate.removesuffix(b"-0.5.0"))
                   if ro.count(b"/z_vendor/"+name+tail+b"\0")==1]
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        size = end-start
        pointers = {base+start}
        label = f"{suffix.decode()}:{line}:{col}"
    record = struct.pack("<QQII",0,size,line,col)
    options = sorted(k for k,v in slots.items() if v in pointers and
                     relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-len(record) and
                     read(relro,k,len(record))==record)
    require(options,"missing data record")
    return label,options


def data_fields(sources,symbols,ro,base,relro,slots):
    records = {}
    for va,(obj,sym,_) in sources.items():
        for off,kind,_,ref in fields(obj,sym):
            if kind!=2:
                continue
            src = obj
            if not isinstance(ref["st_shndx"],int):
                src,ref = symbols[ref.name]
            section = src.get_section(ref["st_shndx"])
            if section.name.startswith(".data.rel.ro"):
                records[va,off] = locations(src,section,ro,base,relro,slots)
    # Test the linker-order hypothesis on seven distinct code placements
    # referring to the same source location.
    fq = sorted(k for k,(name,_) in records.items() if name.endswith("/fields/fq.rs:3:10"))
    require(len(fq)==len({k[0] for k in fq})==7,"field location cardinality")
    copies = records[fq[0]][1]
    require(len(copies)==7 and all(records[k][1]==copies for k in fq),"field location copies")
    result = {}
    for key,(label,options) in records.items():
        if key in fq:
            address = copies[fq.index(key)]
        elif label=="failed to write whole buffer":
            # First field location in the second cluster belongs to the
            # same revm_precompile codegen unit as the serializer.
            anchor = next(k for k in fq if k[0]>key[0])
            require(sources[anchor[0]][0] is sources[key[0]][0],"serialization unit")
            address = min(options,key=lambda x:abs(x-copies[fq.index(anchor)]))
        else:
            address = options[0]
        result[key] = (label,address,options)
    return result


def constant(obj,sym,symbols,ro,base,late):
    if not isinstance(sym["st_shndx"],int):
        obj,sym = symbols[sym.name]
    section = obj.get_section(sym["st_shndx"])
    size = sym["st_size"] or section["sh_entsize"] or section["sh_size"]
    require(section.name.startswith(".rodata") and size in (16,32,64),"constant type")
    start = sym["st_value"]
    raw = section.data()[start:start+size]
    require(len(raw)==size,"source data size")
    align = size if size<64 else section["sh_addralign"]
    options = []
    off = ro.find(raw)
    while off>=0:
        if (base+off)%align==0:
            options.append(base+off)
            if size<64 and len(options)==2:
                break
        off = ro.find(raw,off+1)
    # The early and late callers use the same three unpooled 64-byte
    # constants. The latter group follows the first in rodata.
    address = options[int(late and size==64)]
    return f"{size}-byte constant {digest(raw)}",address,options


def compare(deps):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 SHA-256")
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
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    symbols,candidates = objects(deps)
    old = prior()
    sources = {}
    for va,(_,row) in old.items():
        crate = ".ark_bn254-" if va<0x5be9230 else ".revm_precompile-"
        options = candidates[row["source_body_sha256"]]
        sources[va] = next((x for x in options if crate in x[0].filename),options[0])
    locations_by_field = data_fields(sources,symbols,ro,base,relro,slots)
    output,records = bytearray(),[]
    for va,(obj,sym,raw) in sorted(sources.items()):
        name,row = old[va]
        require(frames[va]==row["end"]==va+len(raw),"FDE extent")
        linked,control,early = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"original placeholder")
            label,options = ref.name,[]
            if kind==4:
                src,callee = obj,ref
                if not isinstance(ref["st_shndx"],int):
                    src,callee = symbols[ref.name]
                elif not ref.name:
                    label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    callee, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==label]
                address,options = A["function_va"](src,callee,va,text,by_length)
            elif kind==9:
                address = external[label]
            else:
                require(kind==2,"unexpected field")
                if (va,off) in locations_by_field:
                    label,address,options = locations_by_field[va,off]
                else:
                    label,address,options = constant(obj,ref,symbols,ro,base,".revm_precompile-" in obj.filename)
            other = next((k for k in options if k!=address),address+16)
            first = options[0] if label.startswith("64-byte constant") else address
            for result,choice in ((linked,address),(control,other),(early,first)):
                struct.pack_into("<i",result,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=address,
                               placements=options,control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"prior target hash")
        require(native==linked,f"linked mismatch at {va:#x}")
        require(native!=control,"negative control")
        records.append(dict(id=name,symbol=sym.name,member=obj.filename,offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            first_copy_mismatches=sum(a!=b for a,b in zip(early,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,lock_sha256=digest((PACKET.parent/A["LOCK"]).read_bytes()),records=records)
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
