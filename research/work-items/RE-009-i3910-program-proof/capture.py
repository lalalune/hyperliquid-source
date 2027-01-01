"""Capture unplaced symbols and their RELA edges from saved x86-64 ThinLTO objects."""
from io import BytesIO
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def one(items):
    item, = items
    return item


def object_file(path):
    image = ELFFile(BytesIO(path.read_bytes()))
    require(image["e_type"] == "ET_REL" and image["e_machine"] == "EM_X86_64"
            and image.little_endian and image.elfclass == 64, "Linux x86-64 relocatable")
    return image


def edges(elf, index):
    out = []
    for table in elf.iter_sections():
        if table["sh_type"] != "SHT_RELA" or table["sh_info"] != index:
            continue
        syms = elf.get_section(table["sh_link"])
        for r in table.iter_relocations():
            sym = syms.get_symbol(r["r_info_sym"])
            name = sym.name or elf.get_section(sym["st_shndx"]).name
            out.append([r["r_offset"], r["r_info_type"], r["r_addend"], name])
    return out


def entire(elf, sym, kind):
    k = sym["st_shndx"]
    sec = elf.get_section(k)
    require(sym["st_info"]["type"] == kind and sym["st_value"] == 0
            and sym["st_size"] == sec.data_size > 0, "partial symbol")
    return sec.data(), edges(elf, k)


def frame(elf, name):
    index = elf.get_section_index(".eh_frame")
    raw = elf.get_section(index).data()
    rel = edges(elf, index)
    pc = one(o for o, kind, add, symbol in rel if [kind, add, symbol] == [2, 0, ".text." + name])
    at = pc - 8
    size, back = struct.unpack_from("<II", raw, at)
    start = at + 4 - back
    common = struct.unpack_from("<I", raw, start)[0] + 4
    cie, fde = raw[start:start + common], raw[at:at + size + 4]
    require(0 <= start and start + common <= at and at + len(fde) <= len(raw), "object frame")
    table = ".gcc_except_table." + name
    require([r for r in rel if start <= r[0] < start + common] ==
            [[start + 19, 2, 0, "DW.ref.rust_eh_personality"]], "compiler CIE augmentation")
    require([r for r in rel if at <= r[0] < at + len(fde)] ==
            [[pc, 2, 0, ".text." + name], [pc + 9, 2, 0, table]], "compiler FDE fields")
    k = elf.get_section_index(table)
    require(not edges(elf, k), "unexpected exception relocation")
    return dict(cie=cie.hex(), fde=fde.hex(), lsda=elf.get_section(k).data().hex(),
                cie_offset=start, fde_offset=at, terminal=at + size + 4 == len(raw))


def function(elf, name):
    sym = one(s for s in elf.get_section_by_name(".symtab").iter_symbols()
              if s.name == name and s["st_shndx"] != "SHN_UNDEF")
    require(elf.get_section(sym["st_shndx"]).name == ".text." + name, "function section")
    raw, fields = entire(elf, sym, "STT_FUNC")
    return dict(name=name, raw=raw.hex(), fields=fields, **frame(elf, name))


def collect(directory, crate, units):
    files = sorted(Path(directory).glob(f"{crate}.{crate}.*.rcgu.o"))
    # The small alternate emits only three nonempty units with a ceiling of four.
    require(len(files) == (units if crate == "cells" else 3), "missing compiler units")
    cells = crate == "cells"
    matches = []
    for f in files:
        elf = object_file(f)
        syms = list(elf.get_section_by_name(".symtab").iter_symbols())
        defined = [s for s in syms if s["st_shndx"] != "SHN_UNDEF"]
        if cells:
            roots = [s for s in defined if s["st_info"]["type"] == "STT_OBJECT" and "7program7PROGRAM" in s.name]
        else:
            roots = [s for s in defined if s["st_info"]["type"] == "STT_FUNC" and "5probe4name" in s.name]
        if not roots:
            continue
        root = one(roots)
        found = dict(unit=f.name)
        if cells:
            sec = elf.get_section(root["st_shndx"])
            require(sec.name == ".data." + root.name and sec["sh_addralign"] == 8, "PROGRAM section")
            cell, refs = entire(elf, root, "STT_OBJECT")
            o, typ, add, dest = one(refs)
            require([o, typ, add] == [0, 1, 0] and dest.startswith(".text._ZN5cells7program4name"),
                    "PROGRAM callback")
            name = dest.removeprefix(".text.")
            found["cell"] = dict(name=root.name, raw=cell.hex(), edge=refs[0])
        else:
            name = root.name
        code = function(elf, name)
        dest = one(s for _, _, _, s in code["fields"] if "drop_in_place$LT$std..io..error..Error" in s)
        require(dest.startswith(".text."), "out-of-unit destructor")
        found.update(callback=code, destructor=function(elf, dest.removeprefix(".text.")))
        matches.append(found)
    result = one(matches)
    if cells:
        lib = one(sorted(Path(directory).glob("cells.std-*.rcgu.o")))
        std = object_file(lib)
        symbol = one(s for s in std.get_section_by_name(".symtab").iter_symbols()
                     if s["st_info"]["type"] == "STT_FUNC" and s.name.endswith("3env11current_exe")
                     and s["st_shndx"] != "SHN_UNDEF")
        raw, fields = entire(std, symbol, "STT_FUNC")
        result["current_exe"] = dict(name=symbol.name, raw=raw.hex(), fields=fields)
    return result
