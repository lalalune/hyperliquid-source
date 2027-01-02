"""Resolve complete P-256, Keccak and SHA-2 FDEs from two locked offline Rust builds."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ARK = runpy.run_path(str(PACKET.parent / "RE-002-node115-ark-bn254-link/rebuild.py"))
ROOT, TARGET = ARK["ROOT"], ARK["TARGET"]
read, digest, require = ARK["read"], ARK["digest"], ARK["require"]
source_fields = ARK["source_fields"]
PREFIXES = {"vendor":"vendor-census", "ovf-vendor":"vendor-overflow-census",
            "thinlto":"thinlto-std-vendor-census"}
STARTS = (0x5baeed0, 0x5baf8a0, 0x5bb0330, 0x5bb0660, 0x5c63250, 0x5c66b90,
          0x5cda380, 0x5cda910, 0x5cdad40)
CORE = "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2"


def archive_objects(path):
    for member in subprocess.check_output(["ar", "t", path], text=True).splitlines():
        if member.endswith("rcgu.o"):
            data = subprocess.check_output(["ar", "p", path, member])
            yield member, ELFFile(BytesIO(data))


def load_sources(args):
    root = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                        text=True).strip())
    core, = sorted(root.glob("libcore-*.rlib"))
    require(digest(core.read_bytes()) == CORE, "rustc 1.95.0 libcore")
    sha2, = sorted(args.sha.glob("libsha2-*.rlib"))
    objects = [*archive_objects(sha2), *archive_objects(core)]
    for crate in ("p256", "crypto_bigint", "sha2", "tiny_keccak"):
        paths = sorted(args.deps.glob(f"thinlto_sv2-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
        require(paths, "missing post-ThinLTO objects " + crate)
        objects.extend((p.name,ELFFile(BytesIO(p.read_bytes()))) for p in paths)
    by_name, by_hash = {}, {}
    for member, obj in objects:
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not isinstance(sym["st_shndx"],int):
                continue
            if member.startswith("core-") and "panic_const24panic_const_" not in sym.name:
                continue
            section = obj.get_section(sym["st_shndx"])
            if sym["st_value"] or section["sh_size"] != sym["st_size"]:
                continue
            record = (obj,sym,member,section.data())
            by_name[sym.name] = record
            by_hash.setdefault(digest(section.data()),record)
    return by_name,by_hash


def literal(obj, ref, ro, base, slots, relro):
    section = obj.get_section(ref["st_shndx"])
    pos = ref["st_value"]
    size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
    raw = section.data()[pos:pos+size]
    if section.name.startswith(".data.rel.ro"):
        row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_info_type"]==1 and row["r_offset"]==0, "source path pointer")
        sym = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        off = sym["st_value"]+row["r_addend"]
        pointer,length,line,column = struct.unpack("<QQII",raw)
        source = obj.get_section(sym["st_shndx"]).data()[off:off+length]
        suffix, = [s for s in (b"/tiny-keccak-2.0.2/src/lib.rs",b"/sha2-0.9.9/src/sha512/x86.rs")
                   if source.endswith(s)]
        path = b"/z_vendor"+suffix.replace(b"-2.0.2",b"")
        require(pointer==0 and ro.count(path+b"\0")==1,"vendor path")
        end = ro.index(path+b"\0")+len(path)
        start = ro.rindex(b"\0",0,end)+1
        location = struct.pack("<QQII",0,end-start,line,column)
        address, = [k for k,v in slots.items() if v==base+start and
                    relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                    read(relro,k,24)==location]
        return address, f"{suffix.decode()}:{line}:{column}", []
    require(section.name.startswith(".rodata") and len(raw)==size and size, "literal extent")
    hits = []
    offset = ro.find(raw)
    while offset >= 0:
        if not (base+offset)%section["sh_addralign"]:
            hits.append(base+offset)
        offset = ro.find(raw,offset+1)
    require(hits and (size==16 or len(hits)==1), "constant resolution")
    return hits[0], f"{size}-byte constant {digest(raw)}", hits


def compare(args):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET, "node #115 SHA-256")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(n) for n in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        address, = [k for k,v in slots.items() if va==v and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return address
    _,unwind = ARK["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_name,by_hash = load_sources(args)
    old = {}
    for prefix,packet in PREFIXES.items():
        rows = json.loads((PACKET.parent/f"RE-002-node115-{packet}/census.json").read_bytes())["records"]
        for r in rows:
            if r["start"] in STARTS:
                require(r["start"] not in old, "duplicate target")
                old[r["start"]] = (f"node115-{prefix}-{r['start']:x}",r)
    standard = json.loads((PACKET.parent/"RE-002-node115-std-census/census.json").read_bytes())["records"]
    dyn = node.get_section_by_name(".dynsym")
    memcpy, = [r["r_offset"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"]==6 and dyn.get_symbol(r["r_info_sym"]).name=="memcpy"]
    imports = {"memcpy":memcpy}
    for r in standard:
        if r["symbol"].endswith(("5panic","9panic_fmt","16slice_index_fail","18panic_bounds_check")):
            require(digest(read(text,r["start"],r["end"]-r["start"]))==r["target_body_sha256"],"std helper")
            imports[r["symbol"]] = slot_for(r["start"])
    require(len(imports)==5,"standard library binding set")

    def form(source, va):
        obj,sym,_,raw = source
        body,wrong = bytearray(raw),bytearray(raw)
        fields = []
        for off,kind,addend,ref in source_fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked instruction field")
            label,peers = ref.name,[]
            if kind==2:
                addr,label,peers = literal(obj,ref,ro,base,slots,relro)
            elif kind==9 and label in imports:
                addr = imports[label]
            else:
                require(kind in (4,9),"unsupported relocation")
                if not label:
                    label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                other,func,_,callee = by_name[label]
                require(not source_fields(other,func),"unexpected unresolved helper "+label)
                found = [k for k,end in frames.items() if end-k==len(callee) and
                         read(text,k,len(callee))==callee]
                require(len(found)==(2 if "subtle9black_box" in label else 1),"helper candidates")
                ordered = sorted(found)
                peers = [slot_for(k) for k in ordered] if kind==9 else ordered
                addr = peers[0]
            other_addr = peers[1] if len(peers)>1 else addr+8
            for buf,v in ((body,addr),(wrong,other_addr)):
                struct.pack_into("<i",buf,off,v+addend-(va+off))
            fields.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=addr,
                               candidates=peers,control_destination=other_addr))
        return bytes(body),bytes(wrong),fields

    records = []
    archive = bytearray()
    def publish(identifier,source,va,prior=None):
        obj,sym,member,raw = source
        linked,wrong,fields = form(source,va)
        native = read(text,va,len(raw))
        require(frames[va]==va+len(raw) and linked==native, f"linked mismatch {va:#x}")
        require(wrong!=native,"control passed")
        if prior:
            require(prior["source_body_sha256"]==digest(raw) and prior["end"]==frames[va] and
                    prior["target_body_sha256"]==digest(native),"prior candidate")
        records.append(dict(id=identifier,symbol=sym.name,member=member,start=va,end=frames[va],
                            offset=len(archive),sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(wrong,native)),fields=fields))
        archive.extend(linked)
        return sym.name

    # The independently compiled overflow helpers also occur in the forms
    # core::num::overflow_panic::{add,sub}. Locate them by their own linked
    # source string and panic_fmt slot at candidate GOT-referenced FDEs.
    for op in ("add","sub"):
        label, = [name for name in by_name if name.endswith(f"panic_const_{op}_overflow")]
        source = by_name[label]
        candidates = {v for k,v in slots.items() if got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]
                      and frames.get(v)==v+len(source[3])}
        va, = [v for v in candidates if form(source,v)[0]==read(text,v,len(source[3]))]
        if op=="add":
            prior, = [r for r in standard if r["start"]==va]
            publish(f"node115-std-{va:x}",source,va,prior)
        else:
            publish(f"node115-crypto-overflow-{va:x}",source,va)
        imports[label] = slot_for(va)

    for va in STARTS:
        identifier,prior = old[va]
        source = by_hash[prior["source_body_sha256"]]
        symbol = publish(identifier,source,va,prior)
        if "tiny_keccak7keccakf7keccakf" in symbol:
            imports[symbol] = slot_for(va)
    report = dict(target_sha256=TARGET,core_sha256=CORE,imports=imports,records=records)
    return {"linked-code.bin":bytes(archive),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("sha",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
