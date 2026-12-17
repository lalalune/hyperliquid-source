"""Link revm modular exponentiation runners and their three gas schedules."""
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
A,K,P,J = D["A"],D["K"],D["P"],D["J"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
W3 = "RE-002-node115-thinlto-wave3-census"
STARTS = (0x5c09890,0x5c0a010,0x5c0a7d0,0x5c0a9e0,0x5c0ad20,0x5c0b080)


def wave_three(deps):
    symbols,candidates = {},defaultdict(list)
    for crate in ("revm_precompile","alloy_primitives"):
        paths = sorted(deps.glob(f"thinlto_w3_revm41-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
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
    return symbols,candidates


def source_location(obj,sym):
    section = obj.get_section(sym["st_shndx"])
    row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(row["r_offset"]==0 and row["r_info_type"]==1,"file pointer")
    file = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
    pos = file["st_value"]+row["r_addend"]
    ptr,size,line,col = struct.unpack("<QQII",section.data())
    path = obj.get_section(file["st_shndx"]).data()[pos:pos+size]
    require(ptr==0 and len(path)==size,"file data")
    return path,line,col


def division(symbols,table,slots,text,frames,ro,base,relro):
    # This helper is not one of the measured functions. Compare its source
    # location sequence and fixed-code similarity on GOT-addressable FDEs.
    obj,sym = symbols[table]
    raw = obj.get_section(sym["st_shndx"]).data()
    refs = fields(obj,sym)
    locations = []
    for _,kind,_,ref in refs:
        if kind!=2:
            continue
        path,line,col = source_location(obj,ref)
        require(b"/src/algorithms/div/" in path,"ruint source")
        locations.append((path.split(b"/")[-1].decode(),line,col))
    require(len(locations)==13,"division locations")
    target_locations = {}
    for va,ptr in slots.items():
        if not (base<=ptr<base+len(ro) and relro["sh_addr"]<=va<=relro["sh_addr"]+relro["sh_size"]-24):
            continue
        _,size,line,col = struct.unpack("<QQII",read(relro,va,24))
        if size>200:
            continue
        name = ro[ptr-base:ptr-base+size]
        if b"/ruint/src/algorithms/div/" in name:
            target_locations[va] = (name.split(b"/")[-1].decode(),line,col)
    addresses = set(frames)&set(slots.values())
    scores = []
    chunks = [raw[i:i+16] for i in range(0,len(raw)-15,16)
              if not any(i<off+4 and off<i+16 for off,_,_,_ in refs)]
    for va in sorted(addresses):
        size = frames[va]-va
        if not len(raw)*3//4<=size<=len(raw)*5//4:
            continue
        body = read(text,va,size)
        actual = []
        for i in range(size-6):
            if body[i] not in (0x48,0x4c) or body[i+1]!=0x8d or body[i+2]&0xc7!=5:
                continue
            ptr = va+i+7+struct.unpack_from("<i",body,i+3)[0]
            if ptr in target_locations:
                actual.append(target_locations[ptr])
        if len(actual)!=len(locations):
            continue
        if [(f,c) for f,_,c in locations]!=[(f,c) for f,_,c in actual]:
            continue
        delta = defaultdict(set)
        for (name,left,_),(_,right,_) in zip(locations,actual,strict=True):
            delta[name].add(right-left)
        if any(len(values)!=1 for values in delta.values()):
            continue
        scores.append(dict(address=va,length=size,common_chunks=sum(chunk in body for chunk in chunks),
                           line_deltas={name:next(iter(values)) for name,values in delta.items()}))
    scores.sort(key=lambda s:s["common_chunks"],reverse=True)
    require(len(scores)==2 and scores[0]["common_chunks"]>scores[1]["common_chunks"],"division ambiguity")
    return dict(symbol=table,member=obj.filename,source_length=len(raw),source_sha256=digest(raw),
                locations=locations,fixed_chunks=len(chunks),candidates=scores)


def compare(sv2,wave3):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    got_entries = {k:v for k,v in slots.items() if got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]}
    def slot_for(va):
        addr, = [k for k,v in got_entries.items() if va==v]
        return addr
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    primary = P["objects"](sv2)
    secondary = wave_three(wave3)
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(J["imports"](node,text,frames,slot_for))
    globals_,obs = D["globals_for"](primary[0],node,text,rodata,relro,slots,by_length,got,slot_for)
    external.update(globals_)
    old = {}
    for prefix,path,objects in (("thinlto","RE-002-node115-thinlto-std-vendor-census",primary),
                                ("w3-thinlto-vendored-crates",W3,secondary)):
        rows = json.loads((PACKET.parent/path/"census.json").read_bytes())["records"]
        if prefix=="thinlto":
            helper, = [r for r in rows if "bytes..bytes..Bytes" in r["symbol"] and
                       "From$LT$alloc..vec..Vec$LT$u8" in r["symbol"]]
        for row in rows:
            va = row["start"]
            if va in STARTS:
                require(va not in old,"duplicate candidate")
                obj,sym = objects[1][row["source_body_sha256"]][0]
                old[va] = (f"node115-{prefix}-{va:x}",row,obj,sym,objects[0])
    require(len(old)==6,"prior windows")
    require(frames[helper["start"]]==helper["end"] and
            digest(read(text,helper["start"],helper["end"]-helper["start"]))==helper["target_body_sha256"],
            "Bytes import")
    names = ("berlin","byzantium","osaka")
    gas = {key:next(va for va,(_,_,_,s,_) in old.items() if key+"_gas_calc" in s.name) for key in names}
    div, = {s.name for va in gas.values() for _,_,_,s in fields(old[va][2],old[va][3]) if "div_rem_by_ref" in s.name}
    div_report = division(secondary[0],div,slots,text,{v:frames[v] for v in got_entries.values() if v in frames},
                          ro,base,relro)
    winners = [slot_for(x["address"]) for x in div_report["candidates"]]
    external[div] = winners[0]
    records,output = [],bytearray()
    for va,(identifier,row,obj,sym,symbols) in sorted(old.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==row["end"]==frames[va],"FDE extent")
        linked,control,runner_up = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"source placeholder")
            label,alternative = ref.name,None
            if kind==2:
                src,s = (obj,ref) if isinstance(ref["st_shndx"],int) else symbols[ref.name]
                section = src.get_section(s["st_shndx"])
                if section.name.startswith(".data.rel.ro") and section["sh_size"]==24:
                    path,line,col = source_location(src,s)
                    tail = b"/src/modexp.rs"
                    require(path.endswith((b"/revm-precompile-36.0.3"+tail,b"/revm-precompile-41.0.0"+tail)),
                            "modexp source")
                    suffix = b"z_forks/revm-precompile"+tail
                    require(ro.count(suffix+b"\0")==1,"path suffix")
                    end = ro.index(suffix+b"\0")+len(suffix)
                    start = ro.rindex(b"\0",0,end)+1
                    record = struct.pack("<QQII",0,end-start,line,col)
                    address, = [k for k,v in slots.items() if v==base+start and
                                relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                                read(relro,k,24)==record]
                    label = f"{suffix.decode()}:{line}:{col}"
                elif section.name.startswith(".rodata"):
                    value = section.data()
                    require(value==b"mid > len","slice message")
                    cutoff = obs["DISCOUNT_TABLE_G1_MSM"]["address"]-base
                    pos = ro.rindex(value,0,cutoff)
                    address,alternative = base+pos,base+ro.rindex(value,0,pos)
                    label = value.decode()
                else:
                    label,address,_ = D["data_address"](obj,ref,symbols,ro,base,relro,slots,text,by_length,va)
            elif label in external:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"external type")
                address = external[label]
            elif "gas_calc" in label:
                key, = [k for k in names if k+"_gas_calc" in label]
                require(kind==9 and key+"_run" in sym.name,"schedule")
                address = slot_for(gas[key])
                alternative = slot_for(gas[names[(names.index(key)+1)%3]])
            elif "From$LT$alloc..vec..Vec$LT$u8" in label:
                require(kind==9 and "bytes..bytes..Bytes" in label,"bytes")
                address = slot_for(helper["start"])
            else:
                require(kind==4,"direct call")
                src,callee = P["resolve"](obj,ref,symbols)
                label = callee.name
                address,_ = A["function_va"](src,callee,va,text,by_length)
            other = alternative or address+8
            second = winners[1] if label==div else address
            for dest,choice in ((linked,address),(control,other),(runner_up,second)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=address,
                               control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==row["target_body_sha256"],"prior target")
        require(native==linked and native!=control,f"comparison {va:#x}")
        require((native!=runner_up)==(va in gas.values()),"division negative")
        records.append(dict(id=identifier,member=obj.filename,symbol=sym.name,offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            alternate_division_mismatches=sum(a!=b for a,b in zip(runner_up,native)),fields=relocs))
        output.extend(linked)
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in (A["LOCK"],W3+"/w3_revm41/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,division_helper=div_report,records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sv2",type=Path)
    parser.add_argument("wave3",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.sv2,args.wave3).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
