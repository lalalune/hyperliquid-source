"""Link RustCrypto k256 routines from the locked sv1 and sv2 source objects."""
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
P256 = PACKET.parent / "RE-002-node115-p256-keccak-sha2-link"
P = runpy.run_path(str(P256/"rebuild.py"))
TARGET, ROOT = P["TARGET"], P["ROOT"]
require,read,digest = P["require"],P["read"],P["digest"]
fields, archive_objects = P["source_fields"],P["archive_objects"]
CAMPAIGNS = {
    **P["PREFIXES"],
    "w2-thinlto":"thinlto-wave2-census",
    "zforks-w2-vendored-crates":"zforks-wave2-byte-matches",
    "unmined-w19":"unmined-crates-wave19-census",
}


def reference_rows():
    rows = {}
    for prefix,packet in CAMPAIGNS.items():
        path = PACKET.parent / ("RE-002-node115-"+packet)
        src = path / ("records.json" if "zforks" in packet else "census.json")
        for r in json.loads(src.read_bytes())["windows" if prefix=="unmined-w19" else "records"]:
            if 0x2f1f5e0 <= r["start"] <= 0x2f340b0:
                rows[r["start"]] = (f"node115-{prefix}-{r['start']:x}",r)
    return rows


def sources(args, rows):
    rlib, = sorted(args.rlib.glob("libk256-*.rlib"))
    objects = list(archive_objects(rlib))
    for number,deps in ((1,args.sv1),(2,args.sv2)):
        paths = sorted(deps.glob(f"thinlto_sv{number}-*.k256-*.k256.*.rcgu.o.rcgu.o"))
        require(paths,"missing k256 objects")
        objects.extend((p.name,ELFFile(BytesIO(p.read_bytes()))) for p in paths)
    by_hash = defaultdict(list)
    definitions = {}
    addresses = defaultdict(set)
    for member,obj in objects:
        obj.member = member
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(sym["st_shndx"],int) or not sym.name:
                continue
            definitions[sym.name] = (obj,sym)
            if sym["st_info"]["type"] != "STT_FUNC":
                continue
            body = obj.get_section(sym["st_shndx"]).data()
            require(len(body)==sym["st_size"] and not sym["st_value"],"function extent")
            h = digest(body)
            by_hash[h].append((member,obj,sym,body))
            for va,(_,row) in rows.items():
                if h == row["source_body_sha256"]:
                    addresses[sym.name].add(va)
    return by_hash,definitions,addresses


def imports(text, ro, base, slots, slot_for, frames):
    report = json.loads((P256/"linked-comparison.json").read_bytes())
    require(report["target_sha256"]==TARGET,"P256 digest")
    bindings = report["imports"].copy()
    subtle, = {f["destination"] for row in report["records"] for f in row["fields"]
               if "subtle9black_box" in f["name"]}
    # Independently locate the mul/neg overflow paths in the core library.
    fmt, = [v for k,v in bindings.items() if k.endswith("9panic_fmt")]
    libdir = Path(subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip())
    core, = sorted(libdir.glob("libcore-*.rlib"))
    require(digest(core.read_bytes())==P["CORE"],"sysroot archive")
    for _,obj in archive_objects(core):
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym.name.endswith(("panic_const_mul_overflow","panic_const_neg_overflow")):
                continue
            raw = obj.get_section(sym["st_shndx"]).data()
            refs = fields(obj,sym)
            require([r[1] for r in refs]==[2,9] and refs[1][3].name.endswith("9panic_fmt"),"panic fields")
            value = obj.get_section(refs[0][3]["st_shndx"]).data()
            require(ro.count(value)==1,"overflow literal")
            hits = []
            for va in set(slots.values()):
                if frames.get(va)!=va+len(raw):
                    continue
                candidate = bytearray(raw)
                for (off,_,a,_),dest in zip(refs,(base+ro.index(value),fmt),strict=True):
                    struct.pack_into("<i",candidate,off,dest+a-va-off)
                if candidate==read(text,va,len(raw)):
                    hits.append(va)
            hit, = hits
            bindings[sym.name] = slot_for(hit)
    return bindings,subtle


def path_locations(obj,section,ro,base,slots,relro):
    r, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(r["r_info_type"]==1 and r["r_offset"]==0,"source pointer")
    filename = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
    pos = filename["st_value"]+r["r_addend"]
    ptr,size,line,column = struct.unpack("<QQII",section.data())
    path = obj.get_section(filename["st_shndx"]).data()[pos:pos+size]
    suffix = path[path.rindex(b"/src/"):]
    crate = path[:path.rindex(b"/src/")].split(b"/")[-1].split(b"-")[0]
    vendor = b"/z_vendor/"+crate+suffix
    require(ptr==0 and crate in (b"k256",b"subtle") and ro.count(vendor+b"\0")==1,"source suffix")
    end = ro.index(vendor+b"\0")+len(vendor)
    begin = ro.rindex(b"\0",0,end)+1
    data = struct.pack("<QQII",0,end-begin,line,column)
    hits = sorted(k for k,v in slots.items() if v==begin+base and
                  relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                  read(relro,k,24)==data)
    label = f"{crate.decode()}{suffix.decode()}:{line}:{column}"
    return label,hits


def compare(args):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 SHA-256")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got,data = [node.get_section_by_name(s) for s in
                                 (".text",".rodata",".data.rel.ro",".got",".data")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        slot, = [k for k,v in slots.items() if v==va and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return slot
    _,unwind = P["ARK"]["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    rows = reference_rows()
    builds,definitions,addresses = sources(args,rows)
    external,subtle = imports(text,ro,base,slots,slot_for,frames)
    # Bound the small constant group by two identical 120-byte point records.
    rlib_objects = {member:obj for options in builds.values() for member,obj,_,_ in options
                    if member.startswith("k256-")}
    pairs = set()
    for obj in rlib_objects.values():
        for sec in obj.iter_sections():
            if sec["sh_size"] != 120 or not sec.name.startswith(".rodata"):
                continue
            raw = sec.data()
            if ro.count(raw)==2:
                a,b = ro.index(raw),ro.rindex(raw)
                if b-a==240:
                    pairs.add((base+a,base+b))
    (first_point,last_point), = pairs
    # The two nearest subtle locations after the last K256 file reference
    # occupy the end of this library's location group.
    paths = []
    for filename in (b"mul.rs",b"field/field_5x52.rs",b"scalar/wide64.rs"):
        suffix = b"/z_vendor/k256/src/arithmetic/"+filename+b"\0"
        require(ro.count(suffix)==1,"vendor source")
        paths.append(base+ro.rindex(b"\0",0,ro.index(suffix))+1)
    k_locations = sorted(k for k,v in slots.items() if v in paths and
                         relro["sh_addr"]<=k<relro["sh_addr"]+relro["sh_size"])
    require(len(k_locations)==70 and k_locations[-1]-k_locations[0]==69*24,"location group")
    def place(obj,va,kind,ref):
        label = ref.name
        if kind in (4,9):
            if not label:
                label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
            if label in external:
                return label,[external[label]]
            if "subtle9black_box" in label:
                return label,[subtle]
            matches = sorted(addresses[label],key=lambda k:abs(k-va))
            require(matches,"unknown reference "+label)
            return label,[slot_for(a) for a in matches] if kind==9 else matches
        require(kind==2,"unknown relocation")
        if not isinstance(ref["st_shndx"],int):
            obj,ref = definitions[ref.name]
        section = obj.get_section(ref["st_shndx"])
        if section.name.startswith(".data.rel.ro"):
            label,hits = path_locations(obj,section,ro,base,slots,relro)
            if len(hits)==3:
                # Three ordered groups of the twelve field arithmetic locations.
                index = int(obj.member.split("-cgu.")[1].split(".")[0])
            elif len(hits)==2:
                index = int("-cgu.04." in obj.member)
            elif label.startswith("subtle/"):
                hits = [k for k in hits if k_locations[-1]<k<=k_locations[-1]+8*24]
                require(len(hits)==2,"subtle location pair")
                index = int(va>=0x2f340b0)
            else:
                require(len(hits)==1,"ambiguous location "+label)
                index = 0
            return label,[hits[index]]+[k for i,k in enumerate(hits) if i!=index]
        if "GEN_LOOKUP_TABLE" in section.name:
            entry, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
            arg = obj.get_section_by_name(".symtab").get_symbol(entry["r_info_sym"])
            fn = obj.get_section(arg["st_shndx"]).name.removeprefix(".text.")
            start, = addresses[fn]
            location, = [k-entry["r_offset"] for k,v in slots.items() if v==start]
            require(len(section.data())==31704 and section.data()==read(data,location,len(section.data())),
                    "lookup table template")
            return "GEN_LOOKUP_TABLE",[location]
        require(section.name.startswith(".rodata"),"unrecognized constant "+section.name)
        pos = ref["st_value"]
        size = ref["st_size"] or section["sh_entsize"] or section["sh_size"]
        raw = section.data()[pos:pos+size]
        hits = []
        off = ro.find(raw)
        while off>=0:
            if (base+off)%section["sh_addralign"]==0:
                hits.append(base+off)
            off = ro.find(raw,off+1)
        require(hits,"missing constant")
        if size==120:
            hits = [h for h in hits if first_point<=h<=last_point]
            if "-cgu.02." in obj.member:
                hits.reverse()
        return f"{size}-byte constant {digest(raw)}",hits[:3]

    archive = bytearray()
    records = []
    for va,(identifier,row) in sorted(rows.items()):
        if row["crate"]!="k256" or row["target_body_sha256"]==row["source_body_sha256"]:
            continue
        options = builds[row["source_body_sha256"]]
        option = 1 if va==0x2f30e10 else 0
        member,obj,sym,raw = options[option]
        linked,wrong = bytearray(raw),bytearray(raw)
        refs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked field")
            label,candidates = place(obj,va,kind,ref)
            addr = candidates[0]
            other = candidates[1] if len(candidates)>1 else addr+8
            for buf,v in ((linked,addr),(wrong,other)):
                struct.pack_into("<i",buf,off,v+addend-va-off)
            refs.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=addr,
                             control_destination=other))
        native = read(text,va,len(raw))
        require(frames[va]==va+len(raw)==row["end"] and digest(native)==row["target_body_sha256"],"target extent")
        require(native==linked,f"linked mismatch {identifier}")
        require(native!=wrong,"wrong placement")
        records.append(dict(id=identifier,symbol=sym.name,member=member,offset=len(archive),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(wrong,native)),fields=refs))
        archive.extend(linked)
    require(len(archive)==82126 and len(records)==22,"function inventory")
    require({f["destination"] for r in records for f in r["fields"]
             if f["name"].startswith("k256/src/")}==set(k_locations),"location coverage")
    report = dict(target_sha256=TARGET,records=records)
    return {"linked-code.bin":bytes(archive),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("rlib","sv1","sv2"):
        parser.add_argument(arg,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
