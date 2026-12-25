"""Re-read each binding in a real, fully linked Rust PIE. No program executes."""
from collections import defaultdict
from pathlib import Path
import json
import sys
import struct

from elftools.elf.elffile import ELFFile
from compiler import digest, only, refs, require


def check(path, compiler):
    names, fns, slots, imported = defaultdict(set), {}, {}, {}
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        require(elf["e_type"]=="ET_DYN" and elf["e_machine"]=="EM_X86_64" and elf.little_endian, "PIE")
        parts = [(s["p_vaddr"],s.data()) for s in elf.iter_segments() if s["p_type"]=="PT_LOAD"]
        for item in elf.get_section_by_name(".symtab").iter_symbols():
            if item["st_shndx"]=="SHN_UNDEF":
                require("_rjem_" not in item.name, "allocator unresolved")
                continue
            at = item["st_value"]
            names[at].add((refs.plain(item.name),item["st_size"]))
            if item["st_info"]["type"]=="STT_FUNC":
                fns[at] = item["st_size"]
        for rel in elf.get_section_by_name(".rela.dyn").iter_relocations():
            if rel["r_info_type"]==8:
                require(not rel["r_info_sym"] and rel["r_offset"] not in slots, "duplicate RELATIVE")
                slots[rel["r_offset"]] = rel["r_addend"]
        base = elf.get_section_by_name(".plt")["sh_addr"]
        for i,rel in enumerate(elf.get_section_by_name(".rela.plt").iter_relocations()):
            require(rel["r_info_type"]==7, "JUMP_SLOT")
            name = elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name
            imported[base+16*(i+1)] = name,rel["r_offset"]

    def read(a,n):
        return only((b[a-lo:a-lo+n] for lo,b in parts if lo<=a and a+n<=lo+len(b)), "file region")

    def code(a,symbol,size,fields,want):
        require((symbol,size) in names[a], ("linked function",symbol,size,hex(a),names[a]))
        raw = read(a,size)
        require(refs.raw_equal.closure.masked(raw,[(i,4) for i in fields])==want, "different linked code")
        return raw

    start = only((a for a in names if (compiler["symbol"],compiler["size"]) in names[a]), "counter")
    body = code(start,compiler["symbol"],compiler["size"],[f[0] for f in compiler["fields"]],
                bytes.fromhex(compiler["body"]))
    rows = []
    for f in compiler["references"]:
        i,c = f["offset"], f["compiled"]
        addr = start+i+4+struct.unpack_from("<i",body,i)[0]-f["delta"]
        bind = slots[addr] if f["kind"]==9 else addr
        info = dict(offset=i,kind=f["kind"],link=hex(addr),destination=hex(bind))
        if "function" in c:
            code(bind,c["function"],c["size"],c["fields"],bytes.fromhex(f["child"]))
            info.update(symbol=c["function"],size=c["size"])
        elif "undefined" in c:
            name = c["undefined"]
            if name=="_Unwind_Resume":
                symbol,slot = imported[bind]
                raw = read(bind,6)
                require(symbol==name and raw[:2]==b"\xff\x25" and bind+6+struct.unpack_from("<i",raw,2)[0]==slot,
                        "unwind import")
            else:
                require(name=="_rjem_sdallocx" and (name,fns[bind]) in names[bind], "allocator")
                info.update(size=fns[bind])
            info.update(symbol=name)
        elif "cell" in c:
            require((c["cell"],32) in names[bind] and read(bind,32).hex()==f["static"]["initial"] and
                    (f["static"]["callback"],f["static"]["size"]) in names[slots[bind]], "initializer")
            info.update(initializer=hex(slots[bind]))
        elif "location" in c:
            path_text,line,column = c["location"]
            require(read(bind+8,16)==struct.pack("<QII",len(path_text),line,column) and
                    read(slots[bind],len(path_text))==path_text.encode(), "Once Location")
        else:
            data=bytes.fromhex(c["data"])
            require(read(bind,len(data))==data, "literal or table")
            for off in c["pointers"]:
                require(slots[bind+off] in fns, "vtable callback")
            if c["pointers"]:
                info.update(methods=[fns[slots[bind+i]] for i in c["pointers"]])
        rows.append(info)
    require(len(rows)==20,"all linked fields")
    return dict(sha256=digest(path.read_bytes()),start=hex(start),size=len(body),
                body_sha256=digest(body),fields=rows)


if __name__=="__main__":
    path = Path(sys.argv[1])
    print(json.dumps(check(path,json.loads(Path(sys.argv[2]).read_bytes())),indent=2))

