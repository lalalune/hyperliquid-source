"""Rebuild the KZG evaluation runner and ark-serialize's error formatter."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
D = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-dispatch-link/rebuild.py"))
A,K,P,M = (D[n] for n in ("A","K","P","M"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
ARK,KZG = 0x5bee620,0x5c3afb0


def source_objects(sv2,non_lto):
    defs,candidates = P["objects"](sv2)
    for crate in ("std","core"):
        paths = sorted(sv2.glob(f"thinlto_sv2-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
        require(paths,"sysroot objects")
        for path in paths:
            obj = ELFFile(BytesIO(path.read_bytes()))
            obj.filename = path.name
            for sym in obj.get_section_by_name(".symtab").iter_symbols():
                if sym.name and isinstance(sym["st_shndx"],int):
                    defs[sym.name] = (obj,sym)
    archive, = non_lto.glob("librevm_precompile-*.rlib")
    plain,sources = {},{}
    for member,obj in K["archive_objects"](archive):
        obj.filename = member
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"],int):
                plain[sym.name] = (obj,sym)
                if "20kzg_point_evaluation3run" in sym.name:
                    raw = obj.get_section(sym["st_shndx"]).data()
                    require(sym["st_value"]==0 and sym["st_size"]==len(raw),"KZG source size")
                    sources[digest(raw)] = [(obj,sym)]
    previous = {}
    for va,label,path,group in ((KZG,"vendor","RE-002-node115-vendor-census/census.json",sources),
                                (ARK,"w2-thinlto",A["WAVE"],candidates)):
        report = json.loads((PACKET.parent/path).read_bytes())
        prior, = [r for r in report["records"] if r["start"]==va]
        obj,sym = group[prior["source_body_sha256"]][0]
        previous[va] = (f"node115-{label}-{va:x}",prior,obj,sym)
    return defs,plain,previous,candidates


def literal_run(obj,refs,ro,base):
    indices = {ref["st_shndx"] for ref in refs}
    run = bytearray()
    offsets = {}
    for i in range(min(indices),max(indices)+1):
        section = obj.get_section(i)
        if section.name.startswith(".rodata."):
            require(section["sh_addralign"]==1,"string alignment")
            offsets[i] = len(run)
            run.extend(section.data())
    require(ro.count(run)==1,"unique source strings")
    start = ro.index(run)
    positions = {}
    for ref in refs:
        index = ref["st_shndx"]
        section = obj.get_section(index)
        require(ref["st_value"]==0,"literal offset")
        positions[index] = (base+start+offsets[index],base+ro.index(section.data()),ro.count(section.data()))
    return positions,dict(address=base+start,size=len(run),sha256=digest(run),segments=len(offsets))


def jump(obj,sym,section,ro,base):
    destinations = []
    for r in obj.get_section_by_name(".rela"+section.name).iter_relocations():
        ref = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        require(ref["st_shndx"]==sym["st_shndx"] and r["r_info_type"]==2
                and r["r_offset"]==4*len(destinations),"local jump")
        destination = ARK+r["r_addend"]-r["r_offset"]
        require(ARK<=destination<ARK+sym["st_size"],"local arm")
        destinations.append(destination)
    require(section.data()==bytes(16) and len(destinations)==4,"four variants")
    choices = []
    for i,(value,) in enumerate(struct.iter_unpack("<i",ro[:len(ro)//4*4])):
        at = base+4*i
        if at+value==destinations[0] and ro[i*4:i*4+16]==struct.pack("<4i",*(v-at for v in destinations)):
            choices.append(at)
    address, = choices
    return address,destinations


def pad_table(obj,sym,defs,relro,slots,text,by_length):
    section = obj.get_section(sym["st_shndx"])
    raw = section.data()
    require(len(raw)==48 and sym["st_value"]==0,"formatter vtable size")
    methods = []
    common = None
    for r in obj.get_section_by_name(".rela"+section.name).iter_relocations():
        require(r["r_info_type"]==1 and r["r_offset"]==24+8*len(methods) and r["r_addend"]==0,"method layout")
        ref = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        src,callee = P["resolve"](obj,ref,defs)
        require("PadAdapter" in callee.name,"formatter method")
        _,hits = A["function_va"](src,callee,0,text,by_length)
        options = {k-r["r_offset"] for k,v in slots.items() if v in hits}
        common = options if common is None else common&options
        methods.append(dict(name=M["symbol_label"](callee.name),candidates=len(hits)))
    require(len(methods)==3,"formatter methods")
    address, = [k for k in common if relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-48
                and read(relro,k,48)==raw]
    for i,row in enumerate(methods):
        row["pointer"] = slots[address+24+8*i]
    return address,methods


def format_adapter(obj,ref,defs,text,by_length,slot_for):
    helper,sym = P["resolve"](obj,ref,defs)
    nearest,hits = A["function_va"](helper,sym,ARK,text,by_length)
    off,kind,addend,target = fields(helper,sym)[0]
    require(kind==9 and "repr_bitpacked4Repr" in target.name and len(fields(helper,sym))==1,"formatter target")
    src,callee = defs[target.name]
    address,options = A["function_va"](src,callee,0,text,by_length)
    require(options==[address],"unique IO repr")
    got = slot_for(address)
    matches = [v for v in hits if read(text,v+off,4)==struct.pack("<i",got+addend-v-off)]
    return min(matches,key=lambda a:abs(ARK-a)),nearest,dict(name=sym.name,pattern_candidates=len(hits),
            callee=target.name,target_address=address,got=got,linked_candidates=matches)


def compare(sv2,non_lto):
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
    defs,plain,prior,candidates = source_objects(sv2,non_lto)
    _,_,ao,asym = prior[ARK]
    _,_,ko,ksym = prior[KZG]
    ref, = [s for _,kind,_,s in fields(ko,ksym) if kind==2
            and ko.get_section(s["st_shndx"]).name.startswith(".data.rel.ro")]
    source = ko.get_section(ref["st_shndx"])
    require(source.data()==bytes(40),"static bytes vtable")
    roles = ("static_clone","static_to_vec","static_to_mut","static_is_unique","static_drop")
    for i,(method,r) in enumerate(zip(roles,ko.get_section_by_name(".rela"+source.name).iter_relocations(),strict=True)):
        symbol = ko.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        name = symbol.name or ko.get_section(symbol["st_shndx"]).name
        require(method in name and r["r_offset"]==8*i and r["r_info_type"]==1 and r["r_addend"]==0,"static bytes role")
    _,template = P["previous"]()
    methods = P["table_methods"](*candidates[template][0],defs)
    tables = P["tables"](methods,slots,relro,text,by_length)
    static = tables[min(k for k in tables if k>KZG)]
    _,globals_found = D["globals_for"](defs,node,text,rodata,relro,slots,by_length,got,slot_for)
    crypto = globals_found["interface6CRYPTO"]
    obj,sym = next(v for k,v in plain.items() if "interface6CRYPTO" in k)
    require(digest(obj.get_section(sym["st_shndx"]).data())==crypto["source_sha256"],"shared CRYPTO source")
    indirect = [defs[s.name] for _,kind,_,s in fields(ao,asym) if kind==2 and s.name]
    core = indirect[0][0]
    require(all(o is core for o,_ in indirect),"one core object")
    core_refs = [s for o,s in indirect if o.get_section(s["st_shndx"]).name.startswith(".rodata")]
    local_refs = [s for _,kind,_,s in fields(ao,asym) if kind==2 and not s.name
                  and not ao.get_section(s["st_shndx"]).name.endswith(asym.name)]
    require(len(core_refs)==len(local_refs)==4,"formatter literals")
    core_offsets,core_run = literal_run(core,core_refs,ro,base)
    local_offsets,local_run = literal_run(ao,local_refs,ro,base)
    output,records = bytearray(),[]
    for va,(identifier,old,obj,sym) in sorted(prior.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==old["end"]==frames[va],"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"source field")
            initial,count,label = None,1,M["symbol_label"](ref.name)
            if va==KZG:
                if kind==9:
                    require("interface6CRYPTO" in ref.name,"global slot")
                    address = crypto["got"]
                elif kind==4:
                    src,callee = P["resolve"](obj,ref,plain)
                    require("OnceLock" in callee.name,"once lock")
                    address,hits = A["function_va"](src,callee,va,text,by_length)
                    require(hits==[address],"unique OnceLock")
                else:
                    require(kind==2,"KZG data")
                    section = obj.get_section(ref["st_shndx"])
                    if section.name==source.name:
                        label,address,count = "static bytes vtable",static["address"],len(tables)
                        initial = tables[min(tables)]["address"]
                    else:
                        data = section.data()
                        require(len(data)==64 and ro.count(data)==1,"KZG constant")
                        label,address = digest(data),base+ro.index(data)
            elif kind==4:
                address,initial,adapter = format_adapter(obj,ref,defs,text,by_length,slot_for)
                count = len(adapter["linked_candidates"])
            else:
                require(kind==2,"formatter data")
                src,target = (obj,ref) if not ref.name else defs[ref.name]
                section = src.get_section(target["st_shndx"])
                if section.name.endswith(asym.name):
                    label = "variant jump table"
                    address,targets = jump(obj,sym,section,ro,base)
                elif section.name.startswith(".data.rel.ro"):
                    label = "PadAdapter vtable"
                    address,pad = pad_table(src,target,defs,relro,slots,text,by_length)
                else:
                    offsets = core_offsets if src is core else local_offsets
                    address,initial,count = offsets[target["st_shndx"]]
                    label = repr(section.data())
            if initial is None:
                initial = address
            other = initial if initial!=address else address+8
            for dest,value in ((linked,address),(first,initial),(control,other)):
                struct.pack_into("<i",dest,off,value+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,name=label,addend=addend,destination=address,
                               candidates=count,initial_destination=initial,control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==old["target_body_sha256"] and native==linked and native!=control,"raw equality")
        records.append(dict(id=identifier,member=obj.filename,symbol=sym.name,offset=len(output),length=len(raw),
            sha256=digest(linked),unlinked_sha256=digest(raw),before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
            control_mismatches=sum(a!=b for a,b in zip(control,native)),
            initial_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in
             (A["LOCK"],"RE-002-node115-vendor-census/gcc-revm4003/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,crypto=crypto,bytes_table=static,core_strings=core_run,
                  variant_names=local_run,branches=targets,pad_methods=pad,adapter=adapter,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sv2",type=Path)
    parser.add_argument("non_lto",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.sv2,args.non_lto).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
