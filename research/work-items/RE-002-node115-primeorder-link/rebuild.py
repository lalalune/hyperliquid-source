"""Link primeorder point operations and elliptic-curve public key construction."""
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
E = runpy.run_path(str(PACKET.parent/"RE-002-node115-ecdsa-link/rebuild.py"))
A,K,P,J,R = (E[n] for n in ("A","K","P","J","R"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields,symbol_label = A["source_fields"],E["symbol_label"]
PUBLIC,ENCODED = 0x15b5d00,0x5c172c0
STARTS = (PUBLIC,0x5c074c0,0x5c089c0,0x5c16d50,ENCODED,0x5c1a500,0x5c1a680)


def sources(sv2,w3,alloy):
    builds = [E["objects"](p,b) for p,b in zip((sv2,w3,alloy),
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
    for prefix,path in (("w2-thinlto",A["WAVE"]),("w3-thinlto-vendored-crates",R["W3"]+"/census.json")):
        for row in json.loads((PACKET.parent/path).read_bytes())["records"]:
            va = row["start"]
            if va in STARTS:
                require(va not in result and row["crate"] in ("primeorder","elliptic-curve"),"source")
                group = 1 if va==PUBLIC else 2 if va==ENCODED else 0
                symbols,candidates = builds[group]
                obj,sym = candidates[row["source_body_sha256"]][0]
                result[va] = (f"node115-{prefix}-{va:x}",row,obj,sym,symbols)
    require(len(result)==7,"previous candidates")
    return result


def constant(obj,sym,ro,base):
    section = obj.get_section(sym["st_shndx"])
    size = sym["st_size"] or section["sh_entsize"] or section["sh_size"]
    require(section.name.startswith(".rodata") and size in (11,16,32,72,88,96,120),"literal")
    start = sym["st_value"]
    raw = section.data()[start:start+size]
    align = size if size in (16,32) else section["sh_addralign"]
    choices = []
    i = ro.find(raw)
    while i>=0:
        if (base+i)%align==0:
            choices.append(base+i)
        i = ro.find(raw,i+1)
    require(choices and len(raw)==size,"source data")
    return raw,choices


def public_data(obj,sym,symbols,ro,base):
    literals = {}
    for _,kind,_,ref in fields(obj,sym):
        if kind!=2:
            continue
        owner,src = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
        raw,options = constant(owner,src,ro,base)
        literals[raw] = options
    require(sorted(map(len,literals))==[88,120,120],"public key constant sizes")
    small, = [s for s in literals if len(s)==88]
    identity, = [s for s in literals if len(s)==120 and s[:32]==bytes(32)]
    generator, = [s for s in literals if len(s)==120 and s!=identity]
    first, = [p for p in literals[identity] if p+len(identity) in literals[small]]
    aligned, = [p for p in literals[generator] if p%16==0]
    return {identity:first,small:first+len(identity),generator:aligned}


def data(obj,ref,symbols,ro,base,relro,slots,text,by_length,caller,public,anchor):
    owner,src = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
    section = owner.get_section(src["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        label,address,hits = E["literal"](obj,ref,symbols,ro,base,relro,slots,text,by_length,caller,(),0)
        if label.endswith("/subtle/src/lib.rs:541:1"):
            address = min(hits,key=lambda a:abs(a-anchor))
        return label,address,hits
    raw,hits = constant(owner,src,ro,base)
    if caller==PUBLIC:
        address = public[raw]
    elif len(raw) in (11,72):
        address = hits[-1]
    else:
        address = hits[0]
    return f"{len(raw)}-byte constant {digest(raw)}",address,hits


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
    selected = sources(sv2,w3,alloy)
    public = public_data(*selected[PUBLIC][2:],ro,base)
    _,_,unit,encoded,symbols = selected[ENCODED]
    methods = {}
    for _,kind,_,ref in fields(unit,encoded):
        if kind==2 and ref.name:
            owner,src = symbols[ref.name]
            section = owner.get_section(src["st_shndx"])
            if section.name.startswith(".data.rel.ro") and section["sh_size"]==32:
                methods[ref.name] = ref
    method, = methods.values()
    label,anchor,_ = E["literal"](unit,method,symbols,ro,base,relro,slots,text,by_length,ENCODED,(),0)
    require(label=="debug vtable","formatting anchor")
    records,output = [],bytearray()
    for va,(identifier,row,obj,sym,symbols) in sorted(selected.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==row["end"]==frames[va],"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked placeholder")
            label,choices = ref.name,[]
            if kind==2:
                label,address,choices = data(obj,ref,symbols,ro,base,relro,slots,text,by_length,va,public,anchor)
            elif label in external or "subtle9black_box" in label:
                require(kind==9,"import kind")
                address = subtle if "subtle9black_box" in label else external[label]
            else:
                require(kind in (4,9),"field type")
                owner,callee = P["resolve"](obj,ref,symbols)
                label = callee.name
                address,choices = A["function_va"](owner,callee,va,text,by_length)
                if kind==9:
                    choices = sorted(k for k,v in got_entries.items() if v in choices)
                    address, = choices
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
