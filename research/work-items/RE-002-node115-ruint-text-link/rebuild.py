"""Resolve ruint parser and StackString FDEs against static node #115."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
D = runpy.run_path(str(PACKET.parent/"RE-002-node115-ruint-div-link/rebuild.py"))
R,A,K = (D[n] for n in ("R","A","K"))
ROOT,TARGET = D["ROOT"],D["TARGET"]
read,digest,require = D["read"],D["digest"],D["require"]
fields = D["fields"]
W3_LOCK = "f148f9b5526daa2eb315d399272ecc31660fd3ed938442ebb70e14f7968caa23"
W3_MANIFEST = "8ce765166be38e8b39c68414854c934305e3e04b2acd9be8d176521427fa7907"
PARSERS = (0x29fd310,0x29fd480,0x29fd610,0x29fd7e0,0x29fd990,0x29fdb60,0x29fde20)
WRITERS = (0x2a01760,0x2b40f40,0x2b41080,0x2b41190,0x2b412d0,0x2b41400,0x2b41530)
WRAPPER = 0x4fb2690


def report_name(name):
    # Only for display after binding the complete ELF symbol. ThinLTO gives
    # internal copies a per-build numeric suffix, even when bytes agree.
    stem,sep,number = name.rpartition(".llvm.")
    return stem if sep and number.isdecimal() else name


def cohorts():
    rows = {}
    packets = (("thinlto-wave2","node115-w2-thinlto-"),
               ("thinlto-wave3","node115-w3-thinlto-vendored-crates-"),
               ("thinlto-wave4","node115-w4-thinlto-vendored-crates-"),
               ("chrono-uint-wave18",""),("revm-alloy-wave18",""))
    for suffix,prefix in packets:
        packet = PACKET.parent/f"RE-002-node115-{suffix}-census"
        doc = json.loads((packet/"census.json").read_bytes())
        for row in doc.get("records",doc.get("windows",[])):
            if row.get("crate")!="ruint":
                continue
            va = row["start"]
            require(va not in rows,"duplicate earlier entry")
            rows[va] = dict(row,id=prefix+f"{va:x}" if prefix else row["id"])
    groups = {}
    for va in (*PARSERS,*WRITERS,WRAPPER):
        key = rows[va]["source_body_sha256"]
        group = {addr:r for addr,r in sorted(rows.items()) if r["source_body_sha256"]==key}
        require(min(group)==va,"representative address")
        groups[va] = group
    require(sum(map(len,groups.values()))==48,"prior FDE count")
    return groups


def objects(paths):
    symbols,sections = {},defaultdict(list)
    for path in sorted(paths):
        obj = ELFFile(BytesIO(path.read_bytes()))
        obj.filename = path.name
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym.name or not isinstance(sym["st_shndx"],int):
                continue
            symbols[sym.name] = obj,sym
            if "ruint" in sym.name and sym["st_info"]["type"]=="STT_FUNC":
                raw = obj.get_section(sym["st_shndx"]).data()
                require(len(raw)==sym["st_size"] and sym["st_value"]==0,"source extent")
                sections[digest(raw)].append((obj,sym))
    return symbols,sections


def wrapper_widths(text,known):
    # Examine callers outside all measured functions. Each success path stores
    # one u64, one 16-byte vector, or two such vectors to the caller's result.
    cases = ((0x49d7d43,64,"49894708"),(0x4abbdc6,128,"410f114708"),
             (0x49fa153,256,"410f114f18410f114708"))
    evidence = {}
    for site,bits,stores in cases:
        op,disp = struct.unpack("<Bi",read(text,site,5))
        va = site+5+disp
        require(op==0xe8 and va in known and site not in known,"external call")
        store = bytes.fromhex(stores)
        require(read(text,site+(26 if bits==256 else 21),len(store))==store,"result copy width")
        evidence[va] = dict(caller=site,bits=bits,stores=stores)
    require(set(evidence)==set(known),"caller coverage")
    return evidence


def sources(wave3,groups,text,by_length):
    symbols,section = objects(wave3.glob("thinlto_w3_revm41-*.thinlto_w3_revm41.*.rcgu.o"))
    bindings,verified = {},{}
    for first in (*PARSERS,*WRITERS):
        group = groups[first]
        candidates = section[group[first]["source_body_sha256"]]
        require(len(candidates)==1,f"source for {first:#x}")
        obj,sym = candidates[0]
        _,hits = A["function_va"](obj,sym,0,text,by_length)
        require(hits==list(group),f"all FDEs for {first:#x}")
        for va in group:
            bindings[va] = obj,sym
        for _,other in candidates:
            verified[other.name] = hits
    wrappers = groups[WRAPPER]
    caller = wrapper_widths(text,wrappers)
    # The power-of-two parser stops at BITS - 1. The confirmed helper groups
    # contain the comparisons against 63, 127 and 255 respectively.
    widths = {0x29fd480:(64,"4883f93f"),0x29fd7e0:(128,"4983fa7f"),0x29fd610:(256,"4981faff000000")}
    width_of = {}
    for first,(bits,pattern) in widths.items():
        obj,sym = bindings[first]
        require(bytes.fromhex(pattern) in obj.get_section(sym["st_shndx"]).data(),"source width guard")
        width_of[first] = bits
    for obj,sym in section[wrappers[WRAPPER]["source_body_sha256"]]:
        refs = fields(obj,sym)
        require(len(refs)==2 and all(k==4 for _,k,_,_ in refs),"two internal calls")
        _,_,_,power = refs[1]
        require("from_str_radix_pow2" in power.name and power.name in symbols,"power-of-two dispatch")
        bits = width_of.get(verified.get(power.name,[None])[0])
        if bits is None:
            continue
        va, = [addr for addr,r in caller.items() if r["bits"]==bits]
        require(va not in bindings and refs[0][3].name in verified,"known parser pair")
        bindings[va] = obj,sym
    require(len(bindings)==48,"complete source binding")
    return bindings,verified,caller


def locations(obj,ref,ro,base,slots,relro):
    path,line,col = R["source_location"](obj,ref)
    tail = path[path.rindex(b"/src/"):]
    require(path.endswith(b"/ruint-1.20.0"+tail) and tail in (b"/src/string.rs",b"/src/fmt.rs"),"source path")
    suffix = b"/z_vendor/ruint"+tail
    require(ro.count(suffix+b"\0")==1,"one path")
    end = ro.index(suffix+b"\0")+len(suffix)
    start = ro.rindex(b"\0",0,end)+1
    body = struct.pack("<QQII",0,end-start,line,col)
    choices = sorted(k for k,v in slots.items() if v==base+start and
                     relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and read(relro,k,24)==body)
    count = 3 if tail==b"/src/string.rs" else 5 if line>=189 else 10
    require(len(choices)==count,"record copy count")
    return f"{suffix.decode()}:{line}:{col}",choices


def shift_right(fmt,ro,base,text,by_length,slot_for):
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = Path(libdir).glob("libcore-*.rlib")
    require(digest(core.read_bytes())==K["P"]["CORE"],"sysroot")
    obj,sym = next((obj,sym) for _,obj in K["archive_objects"](core)
                   for sym in obj.get_section_by_name(".symtab").iter_symbols()
                   if isinstance(sym["st_shndx"],int) and sym.name.endswith("panic_const_shr_overflow"))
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


def compare(args):
    inputs = dict(ruint=digest((D["PACKET"]/"ruint-1.20.0.crate").read_bytes()))
    require(inputs["ruint"]==D["CRATE"],"published archive")
    inputs["wave3"] = digest(args.wave3_lock.read_bytes())
    inputs["manifest"] = digest(args.wave3_lock.with_name("Cargo.toml").read_bytes())
    require(inputs["wave3"]==W3_LOCK and inputs["manifest"]==W3_MANIFEST,"wave 3 scratch inputs")
    pkg, = [p for p in tomllib.loads(args.wave3_lock.read_text(encoding="utf-8"))["package"] if p["name"]=="ruint"]
    require(pkg["version"]=="1.20.0" and pkg["checksum"]==D["CRATE"],"wave 3 package")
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
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    fmt, = [v for k,v in external.items() if k.endswith("9panic_fmt")]
    external.update(shift_right(fmt,ro,base,text,by_length,slot_for))
    groups = cohorts()
    bindings,verified,callers = sources(args.wave3,groups,text,by_length)
    output,rows = bytearray(),[]
    for first,group in groups.items():
        for rank,(va,row) in enumerate(group.items()):
            obj,sym = bindings[va]
            raw = obj.get_section(sym["st_shndx"]).data()
            require(va+len(raw)==frames[va]==row["end"],"target extent")
            require(digest(raw)==row["source_body_sha256"],"source digest")
            if "9write_str" in sym.name:
                anchors = list(groups[0x2a01760])
                rank = min(range(len(anchors)),key=lambda i:abs(anchors[i]-va))
            linked,wrong,initial = bytearray(raw),bytearray(raw),bytearray(raw)
            placements = []
            for off,kind,addend,ref in fields(obj,sym):
                require(raw[off:off+4]==bytes(4),"source relocation")
                chosen = rank
                if kind==2:
                    name,choices = locations(obj,ref,ro,base,slots,relro)
                elif kind==9:
                    name = ref.name
                    choices = [external[name]]
                    chosen = 0
                elif kind==4 and first==WRAPPER:
                    name = ref.name
                    choices = verified[name]
                    chosen = min(range(len(choices)),key=lambda i:abs(choices[i]-va))
                else:
                    require(kind==4 and "10write_char" in sym.name,"writer helper")
                    sec = obj.get_section(ref["st_shndx"])
                    name = sec.name.removeprefix(".text.unlikely.")
                    require("encode_utf8_raw8do_panic" in name,"UTF-8 path")
                    helper, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==name]
                    _,choices = A["function_va"](obj,helper,0,text,by_length)
                    require(len(choices)==5,"five runtime copies")
                address = choices[chosen]
                control = choices[(chosen+1)%len(choices)] if len(choices)>1 else address+8
                for dest,value in ((linked,address),(wrong,control),(initial,choices[0])):
                    struct.pack_into("<i",dest,off,value+addend-va-off)
                placements.append(dict(offset=off,kind=kind,addend=addend,name=report_name(name),destination=address,
                                       placements=choices,control_destination=control))
            native = read(text,va,len(raw))
            if "target_body_sha256" in row:
                require(digest(native)==row["target_body_sha256"],"original target digest")
            else:
                require(row["raw_equal_bytes"]==sum(a==b for a,b in zip(raw,native)),"prior raw count")
            require(linked==native and wrong!=native,f"unmasked {va:#x}")
            rows.append(dict(id=row["id"],member=obj.filename,symbol=report_name(sym.name),offset=len(output),
                             length=len(raw),unlinked_sha256=digest(raw),sha256=digest(linked),
                             before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                             first_copy_mismatches=sum(a!=b for a,b in zip(initial,native)),
                             control_mismatches=sum(a!=b for a,b in zip(wrong,native)),
                             caller_evidence=callers.get(va),fields=placements))
            output.extend(linked)
    report = dict(target_sha256=TARGET,inputs=inputs,records=rows)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wave3","wave3_lock"):
        parser.add_argument(name,type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
