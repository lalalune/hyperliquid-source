"""Read complete post-ThinLTO sections and compiler-side symbols without node data."""
from hashlib import sha256
from pathlib import Path
from io import BytesIO
import json
import re
import struct
import sys
import tarfile
import itertools

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import one, require, word, section


def data(archive):
    if archive.is_dir():
        for mode in ("paths/5", "paths/6", "extra", "name-out", "draw"):
            for path in sorted((archive/mode).glob("*.o")):
                yield str(path.relative_to(archive)), path.read_bytes()
    else:
        with tarfile.open(archive) as t:
            for member in t:
                if member.isfile() and member.name.endswith(".o"):
                    yield member.name, t.extractfile(member).read()


def refs(elf, name):
    table = elf.get_section_by_name(".rela"+name)
    if not table:
        return []
    symbols = elf.get_section(table["sh_link"])
    out = []
    for r in table.iter_relocations():
        target = symbols.get_symbol(r["r_info_sym"])
        out.append([r["r_offset"], target.name or elf.get_section(target["st_shndx"]).name,
                    r["r_info_type"], r["r_addend"]])
    return sorted(out)


def get(elf, s):
    sec = elf.get_section(s["st_shndx"])
    exported = sec.data()
    require(len(exported) == s["st_size"] and s["st_value"] == 0, "whole section")
    obj = dict(symbol=s.name, body=exported.hex(), fields=refs(elf, sec.name))
    for off, _, kind, addend in obj["fields"]:
        require(((kind in (2, 4, 9) and addend == -4) or (kind == 23 and addend in (0, 8))) and exported[off:off+4] == bytes(4), "nonzero RELA")
    if elf.get_section_by_name(".gcc_except_table."+s.name):
        if sec.name == ".text."+s.name:
            return section(elf, s)
        require(sec.name == ".text.unlikely."+s.name, "LSDA section")
        ls = ".gcc_except_table."+s.name
        eh = elf.get_section_by_name(".eh_frame").data()
        table = refs(elf, ".eh_frame")
        pos = one(off-8 for off,n,k,a in table if n == sec.name and k == 2 and a == 0)
        cie = pos+4-word(eh, pos+4)
        require([pos+17,ls,2,0] in table and [cie+19,"DW.ref.rust_eh_personality",2,0] in table and
                not refs(elf, ls), "cold frame relocations")
        return dict(**obj, cie=eh[cie:cie+4+word(eh,cie)].hex(), fde=eh[pos:pos+4+word(eh,pos)].hex(),
                    lsda=elf.get_section_by_name(ls).data().hex())
    eh = elf.get_section_by_name(".eh_frame").data()
    pos = one(off-8 for off,n,k,a in refs(elf, ".eh_frame") if n == sec.name and k == 2 and a == 0)
    cie = pos+4-word(eh, pos+4)
    require(eh[pos+16] == 0, "expected simple CFI")
    return dict(**obj, cie=eh[cie:cie+4+word(eh, cie)].hex(), fde=eh[pos:pos+4+word(eh, pos)].hex(), lsda="")


def clean(s):
    s = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.[0-9]+)?$", "", s)
    s = re.sub(r"\.llvm\.[0-9]+$", "", s)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", s)


def capture(archive):
    table, repeated = {}, set()
    files = {}
    for filename, buf in itertools.chain.from_iterable(data(x) for x in archive):
        mode, file = filename.rsplit("/", 1)
        if mode == "draw" and not file.startswith(("park.draw.", "park.rand-")):
            continue
        if not file.startswith(("driver.", "probe.", "park.")):
            continue
        e = ELFFile(BytesIO(buf))
        require(e["e_machine"] == "EM_X86_64" and e["e_type"] == "ET_REL", "compiler object")
        files[filename] = e
        for s in e.get_section_by_name(".symtab").iter_symbols():
            if not s["st_size"] or s["st_info"]["type"] != "STT_FUNC":
                continue
            key = mode, s.name
            if key in table:
                repeated.add(key)
                continue
            table[key] = filename, sha256(buf).hexdigest(), e, s

    roots = {"paths": ("paths/6", "13numeric_paths", 641), "paths5": ("paths/5", "13numeric_paths", 641),
             "format_err": ("extra", "10format_err", 58), "message": ("extra", "3msg", 110),
             "command": ("extra", "std..process..Command", 699),
             "name": ("name-out", "10fresh_name", 912), "draw": ("draw", "10random_u32", 269)}
    content, source = {}, {}

    def keep(role, key):
        require(key not in repeated, "duplicate selected definition")
        filename, sha, elf, s = table[key]
        obj = get(elf, s)
        print(role, len(obj["body"])//2, filename, sha, obj["symbol"])
        content[role] = obj
        source[role] = filename

    for key, (mode, token, size) in roots.items():
        keep(key, one(k for k, (_, _, _, s) in table.items() if k[0] == mode and token in s.name and s["st_size"] == size))

    def refer(role, parent, off, mode):
        name = one(n for o,n,_,_ in content[parent]["fields"] if o == off).removeprefix(".text.")
        if role in content:
            require(content[role]["symbol"] == name, "symbol differs")
        else:
            keep(role, (mode, name))

    for role, off in [("display", 87), ("format_inner", 118), ("collect", 285), ("panic", 434),
                      ("sort", 541), ("tree", 623)]:
        refer(role, "paths", off, "paths/6")
    refer("render", "paths", 366, "paths/5")
    refer("message", "format_err", 34, "extra")
    refer("borrowed", "format_err", 54, "extra")
    refer("trace", "message", 26, "extra")
    refer("construct", "message", 66, "extra")
    for role, off in [("env", 168), ("env", 501), ("vec", 250), ("boxed", 580)]:
        refer(role, "command", off, "extra")
    refer("fold", "render", 151, "paths/5")
    refer("filter", "collect", 141, "paths/6")
    refer("slice_fail", "command", 416, "extra")
    for role,off in [("date",195), ("u32",217), ("handle",276), ("rc",779), ("init",817)]:
        refer(role, "name", off, "name-out")

    # Check full symbol equality across two independent links of rand.
    name = {o:(n,k,a) for o,n,k,a in content["name"]["fields"]}
    draw = {o:(n,k,a) for o,n,k,a in content["draw"]["fields"]}
    for n,d in [(18,8),(41,31),(88,78),(137,127),(148,138),(779,173),
                (810,199),(817,206),(833,222),(839,228),(894,251),(902,259),(908,265)]:
        require(name[n] == draw[d], "different draw reference")
    require(content["paths"]["body"] == content["paths5"]["body"] and
            content["paths"]["lsda"] == content["paths5"]["lsda"], "partition disagreement")

    def symbol(mode, text):
        return one((e,s) for f,e in files.items() if f.startswith(mode+"/")
                   for s in e.get_section_by_name(".symtab").iter_symbols()
                   if isinstance(s["st_shndx"],int) and s.name==text)

    for role, offsets in (("paths",[99,416,423]), ("command",[403]), ("name",[229,378,386,513,521,833])):
        e = files[source[role]]
        code = one(s for s in e.get_section_by_name(".symtab").iter_symbols()
                   if s.name == content[role]["symbol"])
        sec = e.get_section(code["st_shndx"])
        rel = e.get_section_by_name(".rela"+sec.name)
        syms = e.get_section(rel["sh_link"])
        constants = {}
        for r in rel.iter_relocations():
            off = r["r_offset"]
            if off not in offsets:
                continue
            t = syms.get_symbol(r["r_info_sym"])
            mode = source[role].split("/")[0]
            reader = e
            if not isinstance(t["st_shndx"], int):
                reader,t = symbol(mode,t.name)
            data_sec = reader.get_section(t["st_shndx"])
            if data_sec.name.startswith(".data.rel.ro"):
                raw=data_sec.data()
                require(len(raw)==24 and raw[:8]==bytes(8), "Location")
                n,line,col = struct.unpack_from("<QII",raw,8)
                refs_tab = reader.get_section_by_name(".rela"+data_sec.name)
                rr = one(refs_tab.iter_relocations())
                require(rr["r_info_type"]==1 and rr["r_offset"]==0,"Location type")
                target = reader.get_section(refs_tab["sh_link"]).get_symbol(rr["r_info_sym"])
                sec_data = reader.get_section(target["st_shndx"]).data()
                start = target["st_value"] + rr["r_addend"]
                constants[str(off)] = [sec_data[start:start+n].decode(),line,col]
            else:
                size = t["st_size"] or (16 if data_sec.name==".rodata.cst16" else len(data_sec.data()))
                start=t["st_value"]
                constants[str(off)]=data_sec.data()[start:start+size].hex()
        require(len(constants)==len(offsets), "missing constant")
        content[role]["data"]=constants

    for mode,key in (("name-out","name"),("draw","draw")):
        for off, expected, size, typ in [(18,".tbss.",16,"STT_TLS"),(88,".bss.",8,"STT_OBJECT")]:
            e,t = symbol(mode,name[off][0])
            sec=e.get_section(t["st_shndx"])
            require(sec.name.startswith(expected) and sec["sh_type"]=="SHT_NOBITS" and t["st_size"]==size
                    and t["st_info"]["type"]==typ and t["st_value"]==0,"RNG storage")
            print(mode, typ, t.name, size)
            content[key][typ]=[clean(t.name),size,sec["sh_addralign"]]

    for key, obj in content.items():
        obj["symbol"] = clean(obj["symbol"])
        obj["fields"] = [[o, clean(n), k, a] for o,n,k,a in obj["fields"]]
    return content


if __name__ == "__main__":
    result = capture([Path(s) for s in sys.argv[1:-1]])
    Path(sys.argv[-1]).write_text(json.dumps(result, indent=2, sort_keys=True)+"\n")
