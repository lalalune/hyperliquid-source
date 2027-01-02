"""Link the missing BLAKE3 Hasher::update and check the full local FDE run."""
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
B = runpy.run_path(str(PACKET.parent/"RE-002-node115-blake3-rust-link/rebuild.py"))
A,K,P,J = (B[n] for n in ("A","K","P","J"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields,symbol_label = A["source_fields"],B["symbol_label"]
UPDATE = 0x160b3a0


def sources(driver,rlibs):
    lib, = sorted(rlibs.glob("libblake3-*.rlib"))
    original = []
    for member,obj in K["archive_objects"](lib):
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if "6Hasher6update17" in sym.name and isinstance(sym["st_shndx"],int):
                raw = obj.get_section(sym["st_shndx"]).data()
                original.append(dict(member=member,symbol=sym.name,length=len(raw),sha256=digest(raw)))
    rejected, = original
    require(rejected["length"]==1792,"original candidate")
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = sorted(Path(libdir).glob("libcore-*.rlib"))
    require(digest(core.read_bytes())==K["P"]["CORE"],"core archive")
    objects = list(K["archive_objects"](core))
    objects.extend((p.name,ELFFile(BytesIO(p.read_bytes()))) for p in
                   sorted(driver.glob("probe*.blake3-*.rcgu.o.rcgu.o")))
    defs,candidates = {},defaultdict(list)
    for member,obj in objects:
        obj.filename = member
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym.name and isinstance(sym["st_shndx"],int):
                defs[sym.name] = obj,sym
                if sym["st_info"]["type"]=="STT_FUNC" and "blake3-" in member:
                    section = obj.get_section(sym["st_shndx"])
                    require(sym["st_value"]==0 and sym["st_size"]==section["sh_size"],"source extent")
                    candidates[digest(section.data())].append((obj,sym))
    (obj,sym), = [v for k,v in defs.items() if "6Hasher6update17" in k]
    return obj,sym,defs,candidates,rejected


def capacity_table(obj,ref,defs,slots,relro,text,by_length):
    section = obj.get_section(ref["st_shndx"])
    require(section.data()==struct.pack("<QQQQ",0,32,1,0),"32-byte array")
    row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(row["r_offset"]==24 and row["r_info_type"]==1 and row["r_addend"]==0,"formatter method")
    method = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
    owner,callee = P["resolve"](obj,method,defs)
    require("CapacityError" in callee.name,"array formatter")
    _,hits = A["function_va"](owner,callee,0,text,by_length)
    address, = [k-24 for k,v in slots.items() if v in hits and
                relro["sh_addr"]<=k-24<=relro["sh_addr"]+relro["sh_size"]-32 and
                read(relro,k-24,32)==section.data()]
    return address


def cluster(candidates,frames,text,linked):
    # Stitch independently generated bodies only. Use the previous packet
    # for its 17 linked sections and the new driver's two raw portable bodies.
    report = json.loads((B["PACKET"]/"linked-comparison.json").read_bytes())
    require(report["target_sha256"]==TARGET,"previous packet")
    blob = (B["PACKET"]/"linked-code.bin").read_bytes()
    bodies = {UPDATE:bytes(linked)}
    for row in report["records"]:
        va = int(row["id"].split("-")[-1],16)
        data = blob[row["offset"]:row["offset"]+row["length"]]
        require(va not in bodies and digest(data)==row["sha256"],"previous source")
        bodies[va] = data
    for packet,va in (("vendor-census",0x160d200),("vendor-overflow-census",0x160c470)):
        census = json.loads((PACKET.parent/f"RE-002-node115-{packet}"/"census.json").read_bytes())
        row, = [r for r in census["records"] if r["start"]==va]
        require(row["source_body_sha256"]==row["target_body_sha256"] and row["crate"]=="blake3","portable")
        obj,sym = candidates[row["source_body_sha256"]][0]
        require(not fields(obj,sym),"portable raw")
        bodies[va] = obj.get_section(sym["st_shndx"]).data()
    found = sorted(a for a in frames if B["LOW"]<=a<B["HIGH"])
    require(found==sorted(bodies) and len(found)==20,"complete local FDE list")
    assembled = bytearray()
    for va in found:
        offset = va-B["LOW"]
        require(va%16==0 and 0<=offset-len(assembled)<16 and frames[va]==va+len(bodies[va]),"adjacent FDEs")
        assembled.extend(b"\xcc"*(offset-len(assembled)))
        assembled.extend(bodies[va])
    require(assembled==read(text,B["LOW"],len(assembled)),"complete local bytes")
    code = sum(map(len,bodies.values()))
    return dict(first=B["LOW"],size=len(assembled),sha256=digest(assembled),functions=len(found),
                body_bytes=code,padding_bytes=len(assembled)-code)


def compare(driver,rlibs):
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
    external.update(B["assembly"](text,slot_for))
    obj,sym,defs,candidates,rejected = sources(driver,rlibs)
    va,matched = A["function_va"](obj,sym,0,text,by_length)
    require(matched==[UPDATE] and frames[va]-va==2350,"update candidate")
    shared = B["shared_literals"](obj,ro,base)
    raw = obj.get_section(sym["st_shndx"]).data()
    linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
    relocs = []
    for off,kind,addend,ref in fields(obj,sym):
        require(raw[off:off+4]==bytes(4),"source field")
        label,choices,targets = ref.name,[],[]
        if kind==2:
            section = obj.get_section(ref["st_shndx"])
            if section.name.startswith(".rodata._Z"):
                label = "branch table"
                address,targets = B["jump"](obj,sym,va,section,ro,base)
            elif section.name.startswith(".rodata"):
                value = section.data()
                label = f"{len(value)}-byte message {digest(value)}"
                choices = B["occurrences"](value,ro,base)
                address = shared[value]
            elif section["sh_size"]==32:
                label = "array capacity Debug"
                address = capacity_table(obj,ref,defs,slots,relro,text,by_length)
            else:
                label,address = B["source_location"](obj,ref,ro,base,slots,relro)
        elif label in external:
            require(kind==9,"external type")
            address = external[label]
        else:
            require(kind in (4,9),"code reference")
            owner,callee = P["resolve"](obj,ref,defs)
            label = callee.name
            address,hits = A["function_va"](owner,callee,va,text,by_length)
            require(hits==[address],"unique helper")
            if kind==9:
                address = slot_for(address)
        other = next((v for v in choices if v!=address),address+8)
        for dest,value in ((linked,address),(control,other),(first,choices[0] if choices else address)):
            struct.pack_into("<i",dest,off,value+addend-va-off)
        relocs.append(dict(offset=off,kind=kind,name=symbol_label(label),addend=addend,
                           destination=address,control_destination=other,choices=choices,targets=targets))
    native = read(text,va,len(raw))
    require(native==linked and native!=control,"raw comparison")
    record = dict(id=f"node115-blake3-update-{va:x}",member=obj.filename,symbol=sym.name,
                  offset=0,length=len(raw),unlinked_sha256=digest(raw),sha256=digest(linked),
                  previously_registered=False,before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                  control_mismatches=sum(a!=b for a,b in zip(control,native)),
                  first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in
             (B["THIN"]+"/sv1/Cargo.lock",B["TLS"]+"/rt_rlib_tls_ovf/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,rejected=rejected,records=[record],
                  aggregate=cluster(candidates,frames,text,linked))
    return {"linked-code.bin":bytes(linked),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver",type=Path)
    parser.add_argument("rlibs",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.driver,args.rlibs).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
