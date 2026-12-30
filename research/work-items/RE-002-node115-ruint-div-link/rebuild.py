"""Link the two uniquely matching ruint 1.20.0 div_rem_by_ref bodies."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import tomllib

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-modexp-link/rebuild.py"))
A,K,J = (R[n] for n in ("A","K","J"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
CRATE = "f5e99bff0393163bb25029a6af25d3d8d202ba5b5438a74d1bd8789f5c822970"
LOCK = "74c354eabec4230badf8670b5061be535d743226bd6f2a8b2d5b38a164413e15"


def check(lock):
    require(digest(lock.read_bytes())==LOCK,"scratch lock")
    package, = [p for p in tomllib.loads(lock.read_text(encoding="utf-8"))["package"] if p["name"]=="ruint"]
    require(package["version"]=="1.20.0" and package["checksum"]==CRATE,"ruint version")
    require(digest((PACKET/"ruint-1.20.0.crate").read_bytes())==CRATE,"published crate")
    return dict(scratch=LOCK,original=digest((PACKET.parent/A["LOCK"]).read_bytes()),ruint=CRATE)


def sources(driver,text,by_length):
    entries,tables = {},{}
    for path in sorted([*driver.glob("probe.probe.*rcgu.o"),*driver.glob("probe.ruint-*.rcgu.o.rcgu.o")]):
        obj = ELFFile(BytesIO(path.read_bytes()))
        obj.filename = path.name
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(s["st_shndx"],int):
                continue
            if "14div_rem_by_ref17" in s.name:
                va,hits = A["function_va"](obj,s,0,text,by_length)
                require(hits==[va] and va not in entries,"division body")
                entries[va] = obj,s
            elif "reciprocal_mg105TABLE" in s.name:
                tables[s.name] = obj,s
    require(sorted(entries)==[0x1437400,0x144dde0] and len(tables)==1,"driver outputs")
    name,(obj,sym) = next(iter(tables.items()))
    raw = obj.get_section(sym["st_shndx"]).data()
    require(len(raw)==sym["st_size"]==512 and not sym["st_value"],"reciprocal table")
    return entries,name,raw


def records(obj,src,ro,base,relro,slots):
    # One copy of this entire 13-record sequence per corresponding code unit.
    rows = {}
    columns = defaultdict(list)
    for _,kind,_,ref in fields(obj,src):
        if kind!=2:
            continue
        path,line,col = R["source_location"](obj,ref)
        tail = path[path.rindex(b"/src/"):]
        require(path.endswith(b"/ruint-1.20.0"+tail) and tail.startswith(b"/src/algorithms/div/"),"division path")
        suffix = b"/z_vendor/ruint"+tail
        require(ro.count(suffix+b"\0")==1,"path placement")
        end = ro.index(suffix+b"\0")+len(suffix)
        start = ro.rindex(b"\0",0,end)+1
        body = struct.pack("<QQII",0,end-start,line,col)
        choices = sorted(k for k,v in slots.items() if v==base+start and
                         relro["sh_addr"]<=k<=relro["sh_addr"]+relro["sh_size"]-24 and
                         read(relro,k,24)==body)
        require(len(choices)==3,"three source record copies")
        rows[ref["st_shndx"]] = f"{suffix.decode()}:{line}:{col}",choices
        for i,dst in enumerate(choices):
            columns[i].append(dst)
    require(len(rows)==13,"13 independent locations")
    for group in columns.values():
        require(sorted(group)==[min(group)+24*i for i in range(13)],"full record run")
    return rows


def compare(driver,lock):
    inputs = check(lock)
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
    fmt, = [v for name,v in external.items() if name.endswith("9panic_fmt")]
    external.update(J["shift_panic"](fmt,ro,base,text,by_length,slot_for))
    dyn = node.get_section_by_name(".dynsym")
    external["memmove"], = [r["r_offset"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
                            if r["r_info_type"]==6 and dyn.get_symbol(r["r_info_sym"]).name=="memmove"]
    entries,table,raw_table = sources(driver,text,by_length)
    require(ro.count(raw_table)==1,"one 512-byte reciprocal table")
    table_addr = base+ro.index(raw_table)
    external[table] = slot_for(table_addr)
    output,rows = bytearray(),[]
    for rank,(va,(obj,sym)) in enumerate(sorted(entries.items())):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va] and len(raw)==sym["st_size"] and not sym["st_value"],"extent")
        locations = records(obj,sym,ro,base,relro,slots)
        linked,control,first = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked field")
            if kind==2:
                name,choices = locations[ref["st_shndx"]]
                address = choices[rank]
                wrong = choices[(rank+1)%3]
            else:
                require(kind==9,"GOT relocation")
                name = ref.name
                address = external[name]
                wrong,choices = address+8,[address]
            for dest,value in ((linked,address),(control,wrong),(first,choices[0])):
                struct.pack_into("<i",dest,off,value+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=name,destination=address,
                               placements=choices,control_destination=wrong))
        native = read(text,va,len(raw))
        require(linked==native and control!=native,f"raw comparison {va:#x}")
        rows.append(dict(id=f"node115-ruint-div-{va:x}",member=obj.filename,symbol=sym.name,
                         offset=len(output),length=len(raw),unlinked_sha256=digest(raw),sha256=digest(linked),
                         previously_registered=False,before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                         control_mismatches=sum(a!=b for a,b in zip(control,native)),
                         first_copy_mismatches=sum(a!=b for a,b in zip(first,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,inputs=inputs,reciprocal=dict(sha256=digest(raw_table),
                  address=table_addr,got=external[table]),records=rows)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("driver",type=Path)
    parser.add_argument("lock",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.driver,args.lock).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
