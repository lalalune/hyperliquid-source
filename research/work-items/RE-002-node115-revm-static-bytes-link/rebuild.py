"""Recover the revm Bytes vtables, linked wrappers and local static_clone copies."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
A = runpy.run_path(str(PACKET.parent/"RE-002-node115-ark-bn254-link/rebuild.py"))
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
LOW,HIGH = 0x5c09000,0x5c3c000


def objects(deps):
    symbols,candidates = {},defaultdict(list)
    for crate in ("bytes","revm_precompile"):
        paths = sorted(deps.glob(f"thinlto_sv2-*.{crate}-*.{crate}.*.rcgu.o.rcgu.o"))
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


def previous():
    path = PACKET.parent/"RE-002-node115-vendor-census/census.json"
    old = {}
    for r in json.loads(path.read_bytes())["records"]:
        va = r["start"]
        if LOW<=va<HIGH and r["crate"]=="revm-precompile" and r["end"]-va in (154,160):
            old[va] = (f"node115-vendor-{va:x}",r)
    require(len(old)==6,"BN254 wrappers")
    path = PACKET.parent/"RE-002-node115-revm-alloy-wave18-census/census.json"
    wave = json.loads(path.read_bytes())
    require(wave["target_sha256"]==TARGET,"wave 18 digest")
    templates = set()
    for r in wave["windows"]:
        if LOW<=r["start"]<HIGH and r["end"]-r["start"]==146:
            old[r["start"]] = (r["id"],r)
            templates.add(r["source_body_sha256"])
    template, = templates
    require(len(old)==18,"previous wrappers")
    return old,template


def resolve(obj,ref,symbols):
    if not isinstance(ref["st_shndx"],int):
        return symbols[ref.name]
    if ref.name:
        return obj,ref
    name = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
    sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==name]
    return obj,sym


def table_methods(obj,wrapper,symbols):
    ref, = [s for _,kind,_,s in fields(obj,wrapper) if kind==2]
    table = obj.get_section(ref["st_shndx"])
    require(table.data()==bytes(40),"empty five-slot source table")
    methods = []
    for i,row in enumerate(obj.get_section_by_name(".rela"+table.name).iter_relocations()):
        require(row["r_info_type"]==1 and row["r_addend"]==0 and row["r_offset"]==8*i,"table relocation")
        ref = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        methods.append(resolve(obj,ref,symbols))
    roles = ["static_clone","static_to_vec","static_to_mut","static_is_unique","static_drop"]
    require(all(role in sym.name for role,(_,sym) in zip(roles,methods,strict=True)),"method order")
    return methods


def tables(methods,slots,relro,text,by_length):
    candidates = []
    for obj,sym in methods:
        _,hits = A["function_va"](obj,sym,LOW,text,by_length)
        candidates.append(set(hits))
    require(len(candidates[1])==len(candidates[2])==1,"unique conversion functions")
    result = {}
    for t,clone in slots.items():
        if not LOW<=clone<HIGH or not relro["sh_addr"]<=t<=relro["sh_addr"]+relro["sh_size"]-40:
            continue
        pointers = [slots.get(t+8*i) for i in range(5)]
        if all(p in choices for p,choices in zip(pointers,candidates,strict=True)):
            require(clone not in result,"duplicate table")
            result[clone] = dict(address=t,methods=pointers)
    require(len(result)==5,"local bytes tables")
    return result


def compare(deps):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,relro,got = [node.get_section_by_name(s) for s in (".text",".data.rel.ro",".got")]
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
    old,template = previous()
    shared = candidates[template]
    refs = table_methods(*shared[0],symbols)
    local = tables(refs,slots,relro,text,by_length)
    def clone_after(address):
        return min(k for k in local if k>=address)

    wrappers = {va:candidates[row["source_body_sha256"]][0]
                for va,(_,row) in old.items() if row["source_body_sha256"]!=template}
    runs = {}
    for obj,sym in shared+list(wrappers.values()):
        callee, = [s for _,kind,_,s in fields(obj,sym) if kind==9]
        target = resolve(obj,callee,symbols)
        run,hits = A["function_va"](*target,LOW,text,by_length)
        require(hits==[run],"ambiguous run function")
        runs[sym.name] = (callee.name,run,slot_for(run))
    # For the common 146-byte template, group by the local code cluster
    # of each run function and use the mangled symbol order within a group.
    by_target = defaultdict(list)
    by_source = defaultdict(list)
    for va in by_length[146]:
        if LOW<=va<HIGH:
            by_target[clone_after(va)].append(va)
    for obj,sym in shared:
        by_source[clone_after(runs[sym.name][1])].append((obj,sym))
    require(len(shared)==13 and set(by_target)==set(by_source)==set(local),"common templates")
    alternatives = {}
    for clone,vas in by_target.items():
        group = sorted(by_source[clone],key=lambda row:row[1].name)
        for i,(va,candidate) in enumerate(zip(sorted(vas),group,strict=True)):
            wrappers[va] = candidate
            if len(group)>1:
                alternatives[va] = runs[group[(i+1)%len(group)][1].name][2]
    new, = set(wrappers)-set(old)
    require("blake2_precompile" in wrappers[new][1].name,"missing BLAKE2 placement")
    sources = wrappers.copy()
    for clone in local:
        # Select a source copy from a wrapper on that table. Require
        # matching byte templates for every local static_clone definition.
        users = [src for va,src in wrappers.items() if clone_after(va)==clone]
        copies = [table_methods(*src,symbols)[0] for src in users]
        require(len({obj.get_section(s["st_shndx"]).data() for obj,s in copies})==1,"clone template")
        sources[clone] = copies[0]
    records,output = [],bytearray()
    for va,(obj,sym) in sorted(sources.items()):
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va+len(raw)==frames[va],"FDE extent")
        clone = clone_after(va)
        table = local[clone]["address"]
        other_table = next(t["address"] for c,t in local.items() if c!=clone)
        label = "static-clone" if va in local else "blake2-wrapper"
        identifier = f"node115-revm-{label}-{va:x}"
        linked,control,other_run = bytearray(raw),bytearray(raw),bytearray(raw)
        relocs = []
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"source placeholder")
            if kind==2:
                address,other,name = table,other_table,"bytes::Bytes static vtable"
            else:
                require(kind==9 and ref.name==runs[sym.name][0],"source call")
                name,_,address = runs[sym.name]
                other = alternatives.get(va,address+8)
            for dest,choice in ((linked,address),(control,other),
                                (other_run,other if kind==9 and va in alternatives else address)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocs.append(dict(offset=off,kind=kind,addend=addend,name=name,destination=address,
                               control_destination=other))
        native = read(text,va,len(raw))
        if va in old:
            identifier,row = old[va]
            require(digest(raw)==row["source_body_sha256"] and row["end"]==frames[va],"old source")
            if "target_body_sha256" in row:
                require(digest(native)==row["target_body_sha256"],"old target")
            else:
                require(sum(a==b for a,b in zip(raw,native))==row["raw_equal_bytes"],"old equality count")
        require(native==linked and native!=control,f"comparison at {va:#x}")
        require((other_run!=native)==(va in alternatives),"common-template negative control")
        records.append(dict(id=identifier,previously_registered=va in old,member=obj.filename,
                            symbol=sym.name,offset=len(output),length=len(raw),sha256=digest(linked),
                            unlinked_sha256=digest(raw),before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            alternate_run_mismatches=sum(a!=b for a,b in zip(other_run,native)),fields=relocs))
        output.extend(linked)
    report = dict(target_sha256=TARGET,lock_sha256=digest((PACKET.parent/A["LOCK"]).read_bytes()),
                  tables=list(local.values()),records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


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
