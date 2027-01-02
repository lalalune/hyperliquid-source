"""Rebuild the serial u64 curve25519-dalek-ng FDEs and resolve their original fields."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
K = runpy.run_path(str(PACKET.parent/"RE-002-node115-k256-link/rebuild.py"))
ROOT,TARGET = K["ROOT"],K["TARGET"]
digest,read,require = K["digest"],K["read"],K["require"]
fields, archive_objects = K["fields"],K["archive_objects"]
START, STOP = 0x168be70, 0x16912e6


def role(name):
    return re.sub(r"17h[0-9a-f]{16}E(\.llvm\.\d+)?$","",name.removeprefix(".text."))


def compile_objects(args, work):
    lib, = sorted(args.lib.glob("libcurve25519_dalek_ng-*.rlib"))
    thin, = sorted(args.thin.glob("libcurve25519_dalek_ng-*.rlib"))
    subtle, = sorted(args.lib.glob("libsubtle_ng-*.rlib"))
    subprocess.run(["rustc","+1.95.0","--edition=2021","--crate-name=curve_probe","-Copt-level=3",
                    "-Coverflow-checks=yes","-Clto=thin","-Csave-temps","-Cembed-bitcode=yes",
                    "--extern",f"curve25519_dalek_ng={thin}",f"-Ldependency={args.thin}",
                    "--out-dir",work,PACKET/"exercise.rs"],check=True)
    objects = [*archive_objects(lib),*archive_objects(subtle)]
    paths = sorted(work.glob("curve_probe.curve25519_dalek_ng-*.rcgu.o.rcgu.o"))
    require(paths,"missing post-ThinLTO objects")
    objects.extend((p.name,ELFFile(BytesIO(p.read_bytes()))) for p in paths)
    by_name, by_hash, square = {},defaultdict(list),[]
    for member,obj in objects:
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym.name or not isinstance(sym["st_shndx"],int):
                continue
            by_name[sym.name] = (obj,sym)
            if sym["st_info"]["type"]!="STT_FUNC":
                continue
            raw = obj.get_section(sym["st_shndx"]).data()
            require(sym["st_size"]==len(raw) and sym["st_value"]==0,"section extent")
            candidate = (member,obj,sym,raw)
            by_hash[digest(raw)].append(candidate)
            if "12sqrt_ratio_i17h" in sym.name:
                square.append(candidate)
    return by_name,by_hash,square


def prior():
    result = {}
    for prefix,packet in (("vendor","vendor-census"),("ovf-vendor","vendor-overflow-census"),
                          ("w3-thinlto-vendored-crates","thinlto-wave3-census")):
        path = PACKET.parent/f"RE-002-node115-{packet}/census.json"
        for row in json.loads(path.read_bytes())["records"]:
            if START<=row["start"]<STOP:
                require(row["crate"]=="curve25519-dalek-ng","unexpected source")
                result[row["start"]] = (f"node115-{prefix}-{row['start']:x}",row)
    require(len(result)==22,"prior candidate count")
    return result


def constant(obj,ref,by_name,ro,base,relro,slots):
    if not isinstance(ref["st_shndx"],int):
        obj,ref = by_name[ref.name]
    section = obj.get_section(ref["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_info_type"]==1 and row["r_offset"]==0,"source pointer")
        file = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        pos = file["st_value"]+row["r_addend"]
        ptr,size,line,column = struct.unpack("<QQII",section.data())
        path = obj.get_section(file["st_shndx"]).data()[pos:pos+size]
        tail = path[path.rindex(b"/src/"):]
        suffix = b"/z_vendor/curve25519-dalek-ng"+tail
        require(ptr==0 and path.endswith(b"/curve25519-dalek-ng-4.1.1"+tail) and
                ro.count(suffix+b"\0")==1,"vendor suffix")
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        value = struct.pack("<QQII",0,end-start,line,column)
        address, = [k for k,v in slots.items() if v==base+start and
                    relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                    read(relro,k,24)==value]
        return f"{tail.decode()}:{line}:{column}",address
    require(section.name.startswith(".rodata"),"unknown constant")
    pos = ref["st_value"]
    size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
    raw = section.data()[pos:pos+size]
    require(len(raw)==size and ro.count(raw)==1,"literal occurrence")
    return f"{size}-byte constant {digest(raw)}",base+ro.index(raw)


def compare(args,work):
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
    _,unwind = K["P"]["ARK"]["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    definitions,builds,square = compile_objects(args,work)
    old = prior()
    sources = {va:builds[row["source_body_sha256"]][0] for va,(_,row) in old.items()}
    # The Edwards Add and Sub sections are identical before linking. Keep
    # both source contracts so the complete helper reference can test them.
    choices = builds[old[0x1690f30][1]["source_body_sha256"]]
    add = next(s for s in choices if "arith..Add$LT$" in s[2].name)
    sources[0x1690f30] = next(s for s in choices if "arith..Sub$LT$" in s[2].name)
    missing, = [k for k in frames if START<=k<STOP and k not in sources]
    output, = [s for s in square if len(s[3])==frames[missing]-missing]
    rejected, = [s for s in square if len(s[3])!=frames[missing]-missing]
    sources[missing] = output
    addresses = defaultdict(set)
    for va,(_,_,sym,_) in sources.items():
        addresses[role(sym.name)].add(va)
    # One of the two byte-identical black_box functions has a GOT slot
    # surrounded by the other curve library imports.
    helper, = [(obj,sym) for name,(obj,sym) in definitions.items() if "subtle_ng9black_box" in name]
    obj,sym = helper
    require(not fields(obj,sym),"expected relocation-free helper")
    raw = obj.get_section(sym["st_shndx"]).data()
    options = [slot_for(k) for k,e in frames.items() if e-k==len(raw) and read(text,k,len(raw))==raw]
    cluster = [k for k,v in slots.items() if v in sources and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
    chosen, = [k for k in options if min(cluster)<k<max(cluster)]
    alternate, = [k for k in options if k!=chosen]
    records,archive = [],bytearray()
    end = START
    for va,(member,obj,symbol,raw) in sorted(sources.items()):
        require(va==(end+15)&~15 and frames[va]==va+len(raw),"FDE order or extent")
        archive.extend(b"\xcc"*(va-end))
        end = frames[va]
        linked,wrong = bytearray(raw),bytearray(raw)
        refs = []
        for off,kind,addend,ref in fields(obj,symbol):
            require(raw[off:off+4]==bytes(4),"nonempty source field")
            name = ref.name
            if kind==2:
                name,addr = constant(obj,ref,definitions,ro,base,relro,slots)
            elif kind==9 and name in external:
                addr = external[name]
            elif kind==9 and "subtle_ng9black_box" in name:
                addr = chosen
            else:
                require(kind in (4,9),"unexpected reference")
                name = name or obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                addr, = addresses[role(name)]
                if kind==9:
                    addr = slot_for(addr)
            other = alternate if addr==chosen else addr+8
            for buf,v in ((linked,addr),(wrong,other)):
                struct.pack_into("<i",buf,off,v+addend-va-off)
            refs.append(dict(offset=off,kind=kind,addend=addend,name=name,destination=addr,
                             control_destination=other))
        native = read(text,va,len(raw))
        if va==0x1690f30:
            add_refs = fields(add[1],add[2])
            delta, = [r for r,s in zip(add_refs,fields(obj,symbol),strict=True)
                      if r[3].name!=s[3].name]
            off,kind,addend,ref = delta
            require(kind==9 and add[3]==raw,"alternate source contract")
            alt_dest, = addresses[role(ref.name)]
            other = bytearray(linked)
            struct.pack_into("<i",other,off,slot_for(alt_dest)+addend-va-off)
            mismatches = [i for i,(a,b) in enumerate(zip(native,other,strict=True)) if a!=b]
            require(mismatches,"both Edwards implementations match")
            rejected_add = dict(symbol=add[2].name,field=off,slot=slot_for(alt_dest),differences=mismatches)
        require(native==linked,f"linked mismatch {va:#x}")
        require(not refs or native!=wrong,"placement control passed")
        if va in old:
            identifier,row = old[va]
            require(end==row["end"] and digest(native)==row["target_body_sha256"],"prior mismatch")
        else:
            identifier = f"node115-curve25519-sqrt-{va:x}"
        records.append(dict(id=identifier,symbol=symbol.name,member=member,length=len(raw),offset=len(archive),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(wrong,native)),fields=refs))
        archive.extend(linked)
    require(end==STOP and read(text,START,STOP-START)==archive,"contiguous text comparison")
    report = dict(target_sha256=TARGET,base=START,black_box_slot=chosen,other_slot=alternate,
                  rejected_add=rejected_add,
                  rejected_sqrt=dict(symbol=rejected[2].name,length=len(rejected[3]),sha256=digest(rejected[3])),
                  records=records)
    return {"linked-code.bin":bytes(archive),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lib",type=Path)
    parser.add_argument("thin",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = compare(args,Path(tmp))
    for name,data in outputs.items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
