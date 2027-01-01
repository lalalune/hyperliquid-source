"""Place ECDSA and BN254 verification routines from three locked Rust builds."""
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
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-modexp-link/rebuild.py"))
A,K,P,J = R["A"],R["K"],R["P"],R["J"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
symbol_label = R["D"]["M"]["symbol_label"]
STARTS = (0x1550bc0,0x15f7be0,0x5beb150,0x5beb600,0x5c1eae0,0x5c386f0,0x5c3be70)


def objects(deps,bin_name):
    symbols,candidates = {},defaultdict(list)
    crates = ("k256","p256","crypto_bigint","revm_precompile","ecdsa","primeorder","elliptic_curve")
    paths = sorted(f for crate in crates for f in sorted(deps.glob(f"{bin_name}-*.{crate}-*rcgu.o.rcgu.o")))
    if bin_name=="thinlto_w3_revm41":
        paths.extend(sorted(deps.glob(f"{bin_name}-*.{bin_name}.*.rcgu.o")))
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


def sources(sv2,w3,alloy):
    builds = [objects(p,b) for p,b in zip((sv2,w3,alloy),
              ("thinlto_sv2","thinlto_w3_revm41","thinlto_w3_alloy25"),strict=True)]
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = sorted(Path(libdir).glob("libcore-*.rlib"))
    require(digest(core.read_bytes())==K["P"]["CORE"],"core archive")
    for _,obj in K["archive_objects"](core):
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if isinstance(sym["st_shndx"],int) and sym.name.endswith(("panic_in_cleanup","result13unwrap_failed",
                                                                     "13assert_failedjjEB4_","impjNtB9_7Display3fmt")):
                for symbols,_ in builds:
                    symbols[sym.name] = (obj,sym)
    result = {}
    for prefix,path in (("thinlto","RE-002-node115-thinlto-std-vendor-census/census.json"),
                        ("w2-thinlto",A["WAVE"]),("w3-thinlto-vendored-crates",R["W3"]+"/census.json"),
                        ("vendor","RE-002-node115-vendor-census/census.json")):
        for row in json.loads((PACKET.parent/path).read_bytes())["records"]:
            va = row["start"]
            if va in STARTS:
                require(va not in result,"unique prior window")
                group = 1 if va in STARTS[:2] else 2 if va==0x5c386f0 else 0
                symbols,candidates = builds[group]
                obj,sym = candidates[row["source_body_sha256"]][0]
                result[va] = (f"node115-{prefix}-{va:x}",row,obj,sym,symbols)
    require(len(result)==7,"previous candidates")
    return result


def single_bytes(obj,ro,base):
    # The two source objects use distinct placements of the same byte.
    # Bound them with other source sections in the verification unit.
    sections = [s.data() for s in obj.iter_sections() if s.name.startswith(".rodata")]
    digits, = [b for b in sections if len(b)==65 and set(b)=={0,1,255}]
    parity, = [b for b in sections if b==b"InvalidParityValue"]
    first = ro.index(digits)+len(digits)
    second = ro.rindex(parity)-1
    require(ro[first]==ro[second]==1 and first!=second,"adjacent assertion literals")
    return (base+first,base+second)


def literal(obj,ref,symbols,ro,base,relro,slots,text,by_length,caller,ones,pooled):
    src = obj
    if not isinstance(ref["st_shndx"],int):
        src,ref = symbols[ref.name]
    section = src.get_section(ref["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        if section["sh_size"]==32:
            options = None
            for row in src.get_section_by_name(".rela"+section.name).iter_relocations():
                require(row["r_info_type"]==1 and row["r_addend"]==0,"formatting method")
                method = src.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
                owner,callee = P["resolve"](src,method,symbols)
                address,_ = A["function_va"](owner,callee,caller,text,by_length)
                hits = {k-row["r_offset"] for k,v in slots.items() if v==address}
                options = hits if options is None else options&hits
            address, = [p for p in options if relro["sh_addr"]<=p<=relro["sh_addr"]+relro["sh_size"]-32
                        and read(relro,p,32)==section.data()]
            return "debug vtable",address,[address]
        path,line,col = R["source_location"](src,ref)
        tail = path[path.rindex(b"/src/"):]
        crate = path[:-len(tail)].split(b"/")[-1]
        if crate==b"revm-precompile-36.0.3":
            suffix = b"z_forks/revm-precompile"+tail
        else:
            require(crate in (b"sec1-0.7.3",b"subtle-2.6.1",b"ark-ff-0.5.0"),"source crate")
            suffix, = [b"/z_vendor/"+name+tail for name in (crate,crate.rsplit(b"-",1)[0])
                       if ro.count(b"/z_vendor/"+name+tail+b"\0")==1]
        require(ro.count(suffix+b"\0")==1,"source path")
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        record = struct.pack("<QQII",0,end-start,line,col)
        hits = sorted(k for k,v in slots.items() if v==base+start and
                      relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                      read(relro,k,24)==record)
        # The two subtle assertions belong to distinct compilation units.
        rank = 2 if line==701 and src is not obj else 1
        return f"{suffix.decode()}:{line}:{col}",hits[-rank],hits
    require(section.name.startswith(".rodata"),"literal")
    size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
    start = ref["st_value"]
    raw = section.data()[start:start+size]
    label = f"{size}-byte constant {digest(raw)}"
    if size==1:
        require(raw==b"\1","assertion constant")
        return label,ones[int(src is obj)],list(ones)
    align = size if size in (16,32) else section["sh_addralign"]
    choices = []
    i = ro.find(raw)
    while i>=0:
        if (base+i)%align==0:
            choices.append(base+i)
        i = ro.find(raw,i+1)
    if size==8:
        require(pooled-8 in choices,"adjacent eight-byte constant")
        address = pooled-8
    elif size in (11,88):
        address = choices[-1]
    else:
        require(size in (16,32,46,96),"constant size")
        address = choices[0]
    return label,address,choices


def compare(sv2,w3,alloy):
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
    pooled = J["pooled_zero"](text,ro,base)[0][0]
    selected = sources(sv2,w3,alloy)
    ones = single_bytes(selected[0x5c3be70][2],ro,base)
    records,output = [],bytearray()
    for va,(identifier,row,obj,sym,symbols) in sorted(selected.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==row["end"]==frames[va],"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs,p256 = [],[]
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked placeholder")
            label,choices = ref.name,[]
            if kind==2:
                label,address,choices = literal(obj,ref,symbols,ro,base,relro,slots,text,by_length,va,ones,pooled)
            elif label in external or "subtle9black_box" in label:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"import kind")
                address = subtle if "subtle9black_box" in label else external[label]
            elif "18from_encoded_point" in label and va==0x5c1eae0:
                require(kind==4 and "18from_encoded_point" in selected[0x5c386f0][3].name,"encoded point")
                address = 0x5c386f0
            else:
                require(kind in (4,9),"field type")
                owner,callee = P["resolve"](obj,ref,symbols)
                label = callee.name
                address,choices = A["function_va"](owner,callee,va,text,by_length)
                if kind==9:
                    choices = sorted(k for k,v in got_entries.items() if v in choices)
                    if "13assert_failed17" in label:
                        require(len(p256)>=2,"scalar slots")
                        address = min(choices,key=lambda k:min(abs(k-x) for x in p256))
                    else:
                        address = choices[0]
                    if "4p256" in label:
                        p256.append(address)
            other = next((x for x in choices if x!=address),address+8)
            for result,value in ((linked,address),(control,other),(first,choices[0] if choices else address)):
                struct.pack_into("<i",result,off,value+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=symbol_label(label),
                               destination=address,placements=choices,control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"prior target")
        require(native==linked and native!=control,f"comparison {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=symbol_label(sym.name),offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in
             (A["LOCK"],R["W3"]+"/w3_revm41/Cargo.lock",R["W3"]+"/w3_alloy25/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sv2",type=Path)
    parser.add_argument("w3",type=Path)
    parser.add_argument("alloy",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.sv2,args.w3,args.alloy).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
