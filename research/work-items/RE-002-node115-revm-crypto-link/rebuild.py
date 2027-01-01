"""Resolve the ChaCha, ECDSA and revm-precompile cryptographic call sites in #115."""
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
    0x5bb99e0, 0x5bb9a60, 0x5bba120, 0x5bba800, 0x5bbb030, 0x5bbb630,
    0x5beaf10, 0x5beb3d0, 0x5bebac0, 0x5bed650, 0x5bed690, 0x5bed950,
    0x5c10470, 0x5c10f70, 0x5c168b0, 0x5c1b5e0, 0x5c1c200, 0x5c1cea0,
    0x5c1d0c0, 0x5c37750, 0x5c38870, 0x5c38d60,
)


def prior():
    result = {}
    for prefix,path in (("w2-thinlto",A["WAVE"]),("vendor","RE-002-node115-vendor-census/census.json"),
                        ("ovf-vendor","RE-002-node115-vendor-overflow-census/census.json")):
        for row in json.loads((PACKET.parent/path).read_bytes())["records"]:
            va = row["start"]
            if va in STARTS:
                require(va not in result,"ambiguous source")
                result[va] = (f"node115-{prefix}-{va:x}",row)
    require(len(result)==len(STARTS),"prior windows")
    return result


def objects(deps):
    symbols, candidates = {}, defaultdict(list)
    for crate in ("rand_chacha","revm_precompile","aurora_engine_modexp","std_detect","sha2","ripemd"):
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
    return symbols,candidates


def location(obj,section):
    row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(row["r_offset"]==0 and row["r_info_type"]==1,"source pointer")
    sym = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
    pos = sym["st_value"]+row["r_addend"]
    ptr,size,line,col = struct.unpack("<QQII",section.data())
    require(ptr==0,"pointer placeholder")
    origin = obj.get_section(sym["st_shndx"]).data()[pos:pos+size]
    tail = origin[origin.rindex(b"/src/"):]
    crate = origin[:-len(tail)].split(b"/")[-1]
    prefix = {b"rand_chacha-0.3.1":b"/z_vendor/rand_chacha-0.3.1",
              b"rand_chacha-0.9.0":b"/z_vendor/rand_chacha-0.9.0",
              b"revm-precompile-36.0.3":b"z_forks/revm-precompile",
              b"sha2-0.10.9":b"/z_vendor/sha2",b"ripemd-0.1.3":b"/z_vendor/ripemd"}[crate]
    return prefix+tail,line,col


def constant(obj,sym,symbols,ro,base,relro,slots):
    if not isinstance(sym["st_shndx"],int):
        obj,sym = symbols[sym.name]
    section = obj.get_section(sym["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        suffix,line,col = location(obj,section)
        require(ro.count(suffix+b"\0")==1,"source suffix")
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        record = struct.pack("<QQII",0,end-start,line,col)
        options = sorted(k for k,v in slots.items() if v==base+start and
                         relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-len(record) and
                         read(relro,k,len(record))==record)
        return f"{suffix.decode()}:{line}:{col}",options[0],options
    size = sym["st_size"] or section["sh_entsize"] or section["sh_size"]
    require(section.name.startswith(".rodata") and size in (16,20,32,48,160),f"constant type {size}")
    start = sym["st_value"]
    raw = section.data()[start:start+size]
    require(len(raw)==size,"source data size")
    align = size if size in (16,32) else section["sh_addralign"]
    options = []
    off = ro.find(raw)
    while off>=0:
        if (base+off)%align==0:
            options.append(base+off)
        off = ro.find(raw,off+1)
    require(options and (size<=32 or len(options)==1),"rodata placement")
    return f"{size}-byte constant {digest(raw)}",options[0],options


def detect(symbols,text,by_length,slot_for,slots,node):
    name, = [s for s in symbols if "std_detect" in s and s.endswith("detect_and_initialize")]
    obj,sym = symbols[name]
    va,hits = A["function_va"](obj,sym,0,text,by_length)
    require(hits==[va],"unique external feature detector")
    cache, = [s.name for _,kind,_,s in fields(obj,sym) if kind==9]
    require(cache.endswith("cache5CACHE"),"detector cache")
    # The cache and initializer are consecutive imports, in source order.
    got = slot_for(va)
    bss = node.get_section_by_name(".bss")
    value = slots[got-8]
    require(value%8==0 and bss["sh_addr"]<=value<=bss["sh_addr"]+bss["sh_size"]-8,"cache storage")
    return {name:got,cache:got-8}


def blst(slot_for,text):
    packet = PACKET.parent/"RE-002-node115-blst-server-link"
    report = json.loads((packet/"linked-comparison.json").read_bytes())
    require(report["target_sha256"]==TARGET,"BLST digest")
    data = (packet/"linked-code.bin").read_bytes()
    result = {}
    for r in report["records"]:
        symbol = r["symbol"]
        if symbol.startswith(("blst_p1_","blst_p2_","blst_fp_from","blst_map_to","blst_bendian_from_fp")):
            body = read(text,r["start"],r["end"]-r["start"])
            require(body==data[r["offset"]:r["offset"]+len(body)],"BLST linked bytes")
            result[symbol] = slot_for(r["start"])
    return result


def g2_helper(obj,sym,text,frames,external):
    # The original G2 input helper has different code generation. Locate
    # its four field conversions and two distinct point predicates in order.
    pattern = [s.name for _,kind,_,s in fields(obj,sym) if kind==9 and
               (s.name=="memcmp" or s.name.startswith("blst_"))]
    require(pattern==["memcmp","blst_fp_from_bendian"]*4+
            ["blst_p2_affine_on_curve","blst_p2_affine_in_g2"],"G2 import order")
    wanted = {external[k]:k for k in pattern}
    hits = []
    for va,end in frames.items():
        if not 0x5be0000<=va<0x5c40000:
            continue
        data,seen = read(text,va,end-va),[]
        for off in range(len(data)-5):
            if data[off:off+2]!=b"\xff\x15":
                continue
            addr = va+off+6+struct.unpack_from("<i",data,off+2)[0]
            if addr in wanted:
                seen.append(wanted[addr])
        if seen==pattern:
            hits.append(va)
    address, = hits
    require(frames[address]-address!=sym["st_size"],"expected G2 helper size difference")
    return address,hits


def sha_dispatch(obj,sym,text,frames,slot_for):
    # A unique direct caller of the previously rebuilt SHA-NI helper
    # has a GOT entry. The dispatcher itself is not being credited.
    report = json.loads((K["P256"]/"linked-comparison.json").read_bytes())
    require(report["target_sha256"]==TARGET,"SHA2 report")
    helper, = [r for r in report["records"] if "sha2563x8613digest_blocks" in r["symbol"]]
    target = int(helper["id"].split("-")[-1],16)
    require(digest(read(text,target,frames[target]-target))==helper["sha256"],"SHA-NI body")
    destinations = [obj.get_section(s["st_shndx"]).name for _,k,_,s in fields(obj,sym) if k==4]
    require(any("sha2563x8613digest_blocks" in s for s in destinations),"SHA2 source call")
    hits = []
    for va,end in frames.items():
        if abs(va-target)>0x20000:
            continue
        data = read(text,va,end-va)
        if any(data[i] in (0xe8,0xe9) and va+i+5+struct.unpack_from("<i",data,i+1)[0]==target
               for i in range(len(data)-4)):
            hits.append(va)
    va, = hits
    return slot_for(va),dict(source_length=sym["st_size"],target_length=frames[va]-va,
                            helper=helper["id"],caller=va)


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
    symbols,candidates = objects(deps)
    external,subtle = K["imports"](text,ro,base,slots,slot_for,frames)
    dyn = node.get_section_by_name(".dynsym")
    for r in node.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"]==6:
            external[dyn.get_symbol(r["r_info_sym"]).name] = r["r_offset"]
    external.update(detect(symbols,text,by_length,slot_for,slots,node))
    external.update(blst(slot_for,text))
    sha, = [s for s in symbols if "sha25611compress256" in s]
    external[sha],dispatch = sha_dispatch(*symbols[sha],text,frames,slot_for)
    old = prior()
    output,records,rejected = bytearray(),[],[]
    anchors = defaultdict(list)
    for va,(name,row) in sorted(old.items()):
        options = candidates[row["source_body_sha256"]]
        if va==0x5bb99e0:
            options = options.copy()
            for obj,sym,raw in options.copy():
                paths = [location(obj,obj.get_section(ref["st_shndx"])) for _,kind,_,ref in fields(obj,sym) if kind==2]
                if paths and not all(path+b"\0" in ro for path,_,_ in paths):
                    options.remove((obj,sym,raw))
                    rejected.append(dict(id=name,member=obj.filename,reason="absent vendor path",
                                         locations=[f"{p.decode()}:{l}:{c}" for p,l,c in paths]))
        obj,sym,raw = options[0]
        require(frames[va]==row["end"]==va+len(raw),"FDE extent")
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"original placeholder")
            label,hits = ref.name,[]
            if kind==9 and ("subtle9black_box" in label or label in external):
                address = subtle if "subtle9black_box" in label else external[label]
            elif kind in (4,9):
                src,callee = obj,ref
                if not isinstance(ref["st_shndx"],int):
                    src,callee = symbols[ref.name]
                elif not ref.name:
                    label = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                    callee, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==label]
                if "_extract_g2_input" in label:
                    address,hits = g2_helper(src,callee,text,frames,external)
                    if not any(r["id"]==name for r in rejected):
                        rejected.append(dict(id=name,member=src.filename,reason="G2 helper extent",
                                             source_length=callee["st_size"],target_length=frames[address]-address))
                else:
                    address,hits = A["function_va"](src,callee,va,text,by_length)
                if kind==9:
                    address = slot_for(address)
                    hits = []
            else:
                require(kind==2,"field type")
                label,address,hits = constant(obj,ref,symbols,ro,base,relro,slots)
                if label.startswith("z_forks/") and len(hits)==1:
                    anchors[obj].append(address)
                elif label.startswith("/z_vendor/sha2/"):
                    require(anchors[obj] and len(hits)==2,"two SHA-2 location copies")
                    address = min(hits,key=lambda k:min(abs(k-v) for v in anchors[obj]))
            first_choice = hits[0] if label.startswith("/z_vendor/sha2/") else address
            struct.pack_into("<i",first,off,first_choice+addend-va-off)
            other = next((k for k in hits if k!=address),address+16)
            for result,choice in ((linked,address),(control,other)):
                struct.pack_into("<i",result,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=address,
                               placements=hits,control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"prior target hash")
        require(native==linked,f"linked mismatch at {va:#x}")
        require(native!=control,"negative control")
        records.append(dict(id=name,symbol=sym.name,member=obj.filename,offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,lock_sha256=digest((PACKET.parent/A["LOCK"]).read_bytes()),
                  rejected=rejected,sha_dispatch=dispatch,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()}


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
