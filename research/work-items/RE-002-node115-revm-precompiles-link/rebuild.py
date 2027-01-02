"""Link the three precompile registry routines from Rust release objects."""
import argparse
from collections import defaultdict
from io import BytesIO
from itertools import permutations
import json
from pathlib import Path
import runpy
import struct
import subprocess

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
R = runpy.run_path(str(PACKET.parent/"RE-002-node115-revm-modexp-link/rebuild.py"))
D,A,K,J,P = (R[n] for n in ("D","A","K","J","P"))
M = D["M"]
ROOT,TARGET = A["ROOT"],A["TARGET"]
read,digest,require = A["read"],A["digest"],A["require"]
fields = A["source_fields"]
STARTS = (0x5c17bd0,0x5c184e0,0x5c18c60)


def previous():
    result = {}
    for wave in (2,4):
        path = PACKET.parent/f"RE-002-node115-zforks-wave{wave}-byte-matches/records.json"
        for r in json.loads(path.read_bytes())["records"]:
            va = r["start"]
            if va in STARTS:
                require(va not in result and r["crate"]=="revm-precompile","prior record")
                result[va] = (f"node115-zforks-w{wave}-vendored-crates-{va:x}",r)
    require(len(result)==3,"prior windows")
    return result


def jump_table(obj,src,section,va,ro,base):
    # These source relocations point into the caller, not into another table.
    # Compare the entire table as signed displacements from the table's start.
    targets = []
    rel = obj.get_section_by_name(".rela"+section.name)
    for row in rel.iter_relocations():
        ref = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        require(row["r_info_type"]==2 and row["r_offset"]==4*len(targets)
                and ref["st_shndx"]==src["st_shndx"] and ref["st_value"]==0,"jump entry")
        delta = row["r_addend"]-row["r_offset"]
        require(0<=delta<src["st_size"],"local branch")
        targets.append(va+delta)
    require(section.data()==bytes(len(targets)*4) and len(targets) in (19,38),"jump data")
    options = []
    for i,(value,) in enumerate(struct.iter_unpack("<i",ro[:len(ro)//4*4])):
        at = base+4*i
        if at+value==targets[0]:
            linked = b"".join(struct.pack("<i",dst-at) for dst in targets)
            if ro[i*4:i*4+len(linked)]==linked:
                options.append(at)
    address, = options
    return dict(address=address,targets=targets)


def descriptors(obj,sym,relro,slots):
    indices = sorted({s["st_shndx"] for _,kind,_,s in fields(obj,sym)
                      if kind==2 and obj.get_section(s["st_shndx"]).name.startswith(".data.rel.ro")})
    require(len(indices)==23,"precompile descriptors")
    # Derive a single ordered run by intersecting all 23 source constraints.
    records = []
    bases = None
    section_data,base = relro.data(),relro["sh_addr"]
    for index in indices:
        section = obj.get_section(index)
        row, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
        require(row["r_info_type"]==1 and row["r_offset"]==24 and row["r_addend"]==0,
                "precompile method pointer")
        ref = obj.get_section_by_name(".symtab").get_symbol(row["r_info_sym"])
        raw = section.data()
        require(len(raw)==56 and raw[24:32]==bytes(8),"descriptor size")
        placements = [k-24 for k in slots if base<=k-24<=base+len(section_data)-56
                      and section_data[k-base-24:k-base+32]==raw]
        matches = {k-56*len(records) for k in placements}
        bases = matches if bases is None else bases&matches
        records.append(dict(section=index,method=M["symbol_label"](ref.name),
                            candidates=placements,sha256=digest(raw)))
    first, = bases
    for i,item in enumerate(records):
        item["address"] = first+56*i
        item["pointer"] = slots[item["address"]+24]
    return records


def drop_order(symbols,text,by_length):
    # Exclude the slice impl. The two extend routines and init each reference
    # the array impl, with four distinct monomorphizations in total.
    partials = [(sym["st_shndx"],name,obj,sym) for name,(obj,sym) in symbols.items()
                if "12partial_drop17" in name and "$u3b$$u20$N$u5d$" in name]
    require(len(partials)==4 and len({obj.filename for _,_,obj,_ in partials})==1,"four arrays")
    names = []
    addresses = []
    for _,name,obj,sym in sorted(partials):
        _,hits = A["function_va"](obj,sym,0,text,by_length)
        require(len(hits)==4 and (not addresses or addresses==hits),"matched array helpers")
        addresses = hits
        names.append(name)
    callers = sorted([(sym["st_size"],obj,sym) for name,(obj,sym) in symbols.items()
                      if "11Precompiles6extend" in name or "16init_precompiles" in name],
                     key=lambda r:-r[0])
    require(len(callers)==3 and "16init_precompiles" in callers[0][2].name and
            callers[1][0]>callers[2][0],"ordered callers")
    roles = []
    for size,obj,sym in callers:
        refs = [ref.name for _,_,_,ref in fields(obj,sym) if ref.name in names]
        roles.append(dict(name=sym.name,length=size,order=[names.index(r) for r in refs]))
    require([len(r["order"]) for r in roles]==[5,2,2],"shared cleanup roles")
    return names,addresses,roles


def default_impl(obj,sym,text,by_length):
    # A helper only. This object also has foldhash thread-local references.
    raw = obj.get_section(sym["st_shndx"]).data()
    fs = fields(obj,sym)
    require(len(raw)==662 and sum(k==23 for _,k,_,_ in fs)==4,"default object")
    hits = []
    for va in by_length[len(raw)]:
        data = bytearray(read(text,va,len(raw)))
        for off,kind,_,_ in fs:
            require(kind in (2,4,9,23) and raw[off:off+4]==bytes(4),"default helper field")
            data[off:off+4] = bytes(4)
        if data==raw:
            hits.append(va)
    address, = hits
    return address,hits


def compare(wave3,wave5):
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    require(digest(image)==TARGET,"node #115 digest")
    node = ELFFile(BytesIO(image))
    text,rodata,relro,got = [node.get_section_by_name(s) for s in (".text",".rodata",".data.rel.ro",".got")]
    ro,base = rodata.data(),rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"]==8}
    def slot_for(va):
        addr, = [k for k,v in slots.items() if va==v and got["sh_addr"]<=k<got["sh_addr"]+got["sh_size"]]
        return addr
    _,unwind = A["eh_frame_records"](image)
    frames = {f["start"]:f["end"] for f in unwind}
    by_length = defaultdict(list)
    for va,end in frames.items():
        by_length[end-va].append(va)
    external,_ = K["imports"](text,ro,base,slots,slot_for,frames)
    external.update(A["import_slots"](node,slots,text))
    external.update(J["imports"](node,text,frames,slot_for))
    symbols,candidates,_ = M["objects"](wave5,"w5_evm_alloy_revm41")
    w3,_ = R["wave_three"](wave3)
    names,hits,roles = drop_order(symbols,text,by_length)
    _,peers,layout = drop_order(w3,text,by_length)
    require(peers==hits,"array helper addresses")
    mapping = {i:j for current,alternate in zip(roles,layout,strict=True)
               for i,j in zip(current["order"],alternate["order"],strict=True)}
    require(set(mapping)==set(mapping.values())==set(range(4)),"bijection")
    selected = tuple(hits[mapping[i]] for i in range(4))
    permutations_tested = {p:0 for p in permutations(hits)}
    libdir = subprocess.check_output(["rustc","+1.95.0","--print","target-libdir"],text=True).strip()
    core, = sorted(Path(libdir).glob("libcore-*.rlib"))
    require(digest(core.read_bytes())==K["P"]["CORE"],"core archive")
    for _,obj in K["archive_objects"](core):
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if isinstance(sym["st_shndx"],int) and sym.name.endswith("panic_in_cleanup"):
                symbols[sym.name] = (obj,sym)
    prior = previous()
    bindings = {}
    sources = {}
    for va,(_,r) in sorted(prior.items()):
        obj,sym = candidates[r["source_body_sha256"]][0]
        require(va+sym["st_size"]==frames[va]==r["end"],"source and FDE extent")
        sources[va] = obj,sym
        bindings[sym.name] = va
    table = descriptors(*sources[STARTS[2]],relro,slots)
    data = {row["section"]:row for row in table}
    require(all(row["pointer"] in frames for row in table),"method entries")
    records,output = [],bytearray()
    for va,(identifier,old) in sorted(prior.items()):
        obj,sym = sources[va]
        raw = obj.get_section(sym["st_shndx"]).data()
        linked,control,nearest = bytearray(raw),bytearray(raw),bytearray(raw)
        relocations = []
        jumps = None
        for off,kind,addend,ref in fields(obj,sym):
            require(raw[off:off+4]==bytes(4),"unlinked field")
            label,options,initial = ref.name,[],None
            if kind==2:
                section = obj.get_section(ref["st_shndx"])
                if section.name.startswith(".rodata."):
                    require(section.name==".rodata."+sym.name,"jump table name")
                    jumps = jumps or jump_table(obj,sym,section,va,ro,base)
                    label,address = "local jump table",jumps["address"]
                else:
                    require(obj is sources[STARTS[2]][0] and section.name.startswith(".data.rel.ro"),"descriptor")
                    item = data[ref["st_shndx"]]
                    address,options = item["address"],item["candidates"]
                    label = "descriptor "+item["method"]
                    initial = options[0]
            elif label in external:
                require(kind==(4 if label=="_Unwind_Resume" else 9),"external type")
                address = external[label]
            else:
                require(kind in (4,9),"field type")
                src,callee = P["resolve"](obj,ref,symbols)
                label = callee.name
                if label in names:
                    require(kind==4,"cleanup call")
                    address,options,initial = selected[names.index(label)],hits,min(hits,key=lambda k:abs(k-va))
                elif label in bindings:
                    address = bindings[label]
                elif "Precompiles$u20$as$u20$core..default..Default" in label:
                    address,options = default_impl(src,callee,text,by_length)
                else:
                    address,options = A["function_va"](src,callee,va,text,by_length)
                if kind==9:
                    address = slot_for(address)
                    options = []
            if initial is None:
                initial = address
            other = next((v for v in options if v!=address),address+8)
            for dest,choice in ((linked,address),(control,other),(nearest,initial)):
                struct.pack_into("<i",dest,off,choice+addend-va-off)
            relocations.append(dict(offset=off,kind=kind,addend=addend,name=M["symbol_label"](label),
                                    destination=address,placements=options,initial_destination=initial,
                                    control_destination=other))
        native = read(text,va,len(raw))
        require(digest(native)==old["target_body_sha256"],"target hash")
        require(native==linked and native!=control,f"comparison at {va:#x}")
        for order in permutations_tested:
            trial = bytearray(linked)
            for field in relocations:
                if field["name"] in names:
                    off = field["offset"]
                    value = order[names.index(field["name"])]
                    struct.pack_into("<i",trial,off,value+field["addend"]-va-off)
            permutations_tested[order] += sum(x!=y for x,y in zip(trial,native))
        records.append(dict(id=identifier,member=obj.filename,symbol=sym.name,offset=len(output),length=len(raw),
                            sha256=digest(linked),unlinked_sha256=digest(raw),
                            before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(control,native)),
                            initial_mismatches=sum(a!=b for a,b in zip(nearest,native)),
                            jump_table=jumps,fields=relocations))
        output.extend(linked)
    require([p for p,n in permutations_tested.items() if n==0]==[selected],"unique tested layout")
    locks = {p:digest((PACKET.parent/p).read_bytes()) for p in
             (R["W3"]+"/w3_revm41/Cargo.lock",M["W5"]+"/w5_evm_alloy_revm41/Cargo.lock")}
    report = dict(target_sha256=TARGET,locks=locks,descriptors=table,helper_order=dict(
            source_names=names,wave5=roles,wave3=layout,placements=hits,selected=selected,
            permutations=[dict(order=p,mismatches=n) for p,n in permutations_tested.items()]),records=records)
    return {"linked-code.bin":bytes(output),"linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__=="__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("wave3",type=Path)
    parser.add_argument("wave5",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name,data in compare(args.wave3,args.wave5).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data,"replay drift "+name)
        print(f"{digest(data)}  {name}")
