"""Compare pairing, input extraction and allocation sites from revm 40 and 41."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
J = runpy.run_path(str(PACKET.parent/"RE-002-node115-aurora-modexp-link/rebuild.py"))
A,K = J["A"],J["K"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
W5 = "RE-002-node115-rust-vendor-wave5-census"
STARTS = (0x5be9a10,0x5c0bb80,0x5c0bc00,0x5c1a0a0,0x5c1a1f0,0x5c1d370,0x5c331e0,0x5c34250,0x5c38f70)
LATER = (0x5c1d370,0x5c331e0,0x5c38f70)


def symbol_label(name):
    # Only the displayed name omits the build-local ThinLTO suffix.
    return re.sub(r"\.llvm\.[0-9]+$", "", name)


def previous():
    result = {}
    for prefix,path in (("thinlto","RE-002-node115-thinlto-std-vendor-census/census.json"),
                        ("w2-thinlto",A["WAVE"]),("rust-vendor-w5-vendored-crates",W5+"/census.json"),
                        ("ovf-vendor","RE-002-node115-vendor-overflow-census/census.json")):
        for r in json.loads((PACKET.parent/path).read_bytes())["records"]:
            va = r["start"]
            if va in STARTS:
                require(va not in result,"unique census")
                result[va] = (f"node115-{prefix}-{va:x}",r)
    require(len(result)==len(STARTS),"missing previous window")
    return result


def objects(deps,bin_name):
    symbols,candidates = {},defaultdict(list)
    g2 = []
    for crate in ("ark_ff","revm_precompile"):
        paths = sorted(deps.glob(f"{bin_name}-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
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
                    if "_extract_g2_input" in sym.name:
                        g2.append(dict(length=len(raw),member=path.name,unlinked_sha256=digest(raw)))
    require(len(g2)==1,"G2 extractor")
    return symbols,candidates,g2[0]


def blst(text,slot_for):
    packet = PACKET.parent/"RE-002-node115-blst-server-link"
    report = json.loads((packet/"linked-comparison.json").read_bytes())
    data = (packet/"linked-code.bin").read_bytes()
    require(report["target_sha256"]==TARGET,"BLST digest")
    result = {}
    used = {"blst_fp_from_bendian","blst_p2_affine_on_curve","blst_p2_affine_in_g2","blst_final_exp",
            "blst_fp12_is_one","blst_fp12_mul","blst_fp12_one","blst_miller_loop"}
    for r in report["records"]:
        if r["symbol"] in used:
            raw = read(text,r["start"],r["end"]-r["start"])
            require(data[r["offset"]:r["offset"]+len(raw)]==raw,"BLST bytes")
            result[r["symbol"]] = slot_for(r["start"])
    require(set(result)==used,"all BLST slots")
    return result


def constant(obj,ref,symbols,ro,base,relro,slots):
    if not isinstance(ref["st_shndx"],int):
        obj,ref = symbols[ref.name]
    section = obj.get_section(ref["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_offset"]==0 and row["r_info_type"]==1,"file pointer")
        sym = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        pos = sym["st_value"]+row["r_addend"]
        ptr,size,line,col = struct.unpack("<QQII",section.data())
        path = obj.get_section(sym["st_shndx"]).data()[pos:pos+size]
        tail = path[path.rindex(b"/src/"):]
        crate = path[:-len(tail)].split(b"/")[-1]
        require(ptr==0 and crate in (b"ark-ff-0.5.0",b"ark-bn254-0.5.0",b"ark-ec-0.5.0",b"core"),f"source path {crate} {tail}")
        prefixes = (b"/library/core",) if crate==b"core" else (
            b"/z_vendor/"+crate,b"/z_vendor/"+crate.removesuffix(b"-0.5.0"))
        suffix, = [p+tail for p in prefixes if ro.count(p+tail+b"\0")==1]
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        record = struct.pack("<QQII",0,end-start,line,col)
        hits = sorted(k for k,v in slots.items() if v==base+start and
                      relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                      read(relro,k,24)==record)
        require(hits and (crate==b"core" or len(hits)==1),"location hits")
        return f"{suffix.decode()}:{line}:{col}",hits
    size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
    require(section.name.startswith(".rodata") and size in (8,48,64,768),"source literal")
    pos = ref["st_value"]
    raw = section.data()[pos:pos+size]
    hits = []
    i = ro.find(raw)
    while i>=0:
        if (base+i)%section["sh_addralign"]==0:
            hits.append(base+i)
        i = ro.find(raw,i+1)
    require(len(raw)==size and (len(hits) in (2,6) if size==64 else len(hits)==1),"literal occurrences")
    return f"{size}-byte constant {digest(raw)}",hits


def g2_baseline(non_lto):
    lib, = non_lto.glob("librevm_precompile-*.rlib")
    found = []
    for member,obj in K["archive_objects"](lib):
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if "_extract_g2_input" in sym.name and isinstance(sym["st_shndx"],int):
                raw = obj.get_section(sym["st_shndx"]).data()
                found.append(dict(length=len(raw),member=member,unlinked_sha256=digest(raw)))
    baseline, = found
    return baseline


def compare(sv2,wave5,non_lto):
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
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    external.update(J["imports"](node,text,frames,slot_for))
    external.update(blst(text,slot_for))
    dyn = node.get_section_by_name(".dynsym")
    external["memcmp"], = [r["r_offset"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                           if r["r_info_type"]==6 and dyn.get_symbol(r["r_info_sym"]).name=="memcmp"]
    sources = [objects(sv2,"thinlto_sv2"),objects(wave5,"w5_evm_alloy_revm41")]
    g2 = [x[2] for x in sources]
    require([x["length"] for x in g2]==[902,796],"prior negative")
    g2.append(g2_baseline(non_lto))
    require(g2[1]["unlinked_sha256"]==g2[2]["unlinked_sha256"],"non-LTO source control")
    records,output = [],bytearray()
    for va,(identifier,row) in sorted(previous().items()):
        symbols,candidates,_ = sources[int(va in LATER)]
        obj,sym = candidates[row["source_body_sha256"]][0]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va]==row["end"],"FDE extent")
        data = {off:constant(obj,ref,symbols,ro,base,relro,slots)
                for off,kind,_,ref in fields(obj,sym) if kind==2}
        anchors = [a[0] for name,a in data.values() if len(a)==1 and name.startswith("/z_vendor/")]
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked placeholder")
            label,hits = ref.name,[]
            if kind==2:
                label,hits = data[off]
                if label.startswith("/library/core"):
                    address = min(hits,key=lambda x:min(abs(x-y) for y in anchors))
                else:
                    address = hits[int(label.startswith("64-byte constant"))]
            elif label in external:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"external type")
                address = external[label]
            else:
                require(kind in (4,9),"field type")
                src,callee = obj,ref
                if not isinstance(ref["st_shndx"],int):
                    src,callee = symbols[ref.name]
                elif not ref.name:
                    label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    callee, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==label]
                address,hits = A["function_va"](src,callee,va,text,by_length)
                if "21do_reserve_and_handle" in label:
                    address = max(k for k in hits if k<va)
                if kind==9:
                    address = slot_for(address)
                    hits = []
            other = next((v for v in hits if v!=address),address+8)
            initial = address
            if "21do_reserve_and_handle" in label:
                initial = min(hits,key=lambda k:abs(k-va))
            if label.startswith("64-byte constant"):
                initial = hits[0]
            for dest,choice in ((linked,address),(control,other),(first,initial)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=symbol_label(label),destination=address,
                               placements=hits,initial_destination=initial,control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"target digest")
        require(native==linked and native!=control,f"comparison at {va:#x}")
        records.append(dict(id=identifier,member=obj.filename,symbol=symbol_label(sym.name),offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            initial_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in (A["LOCK"],W5+"/w5_evm_alloy_revm41/Cargo.lock",
                                 "RE-002-node115-vendor-census/gcc-revm4003/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,g2_candidates=g2,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sv2",type=Path)
    parser.add_argument("wave5",type=Path)
    parser.add_argument("non_lto",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.sv2,args.wave5,args.non_lto).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
