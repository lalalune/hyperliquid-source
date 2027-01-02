"""Extract retained post-ThinLTO objects. This side has no input from a captured ELF."""

import argparse
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile

SYMBOLS = (
    "_ZN15jsonrpsee_types6params14ParamsSequence4next17h",
    "_ZN14jsonrpsee_core19proc_macros_support14log_fail_parse17h",
    "_ZN14jsonrpsee_core19proc_macros_support24log_fail_parse_as_object17h",
)


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def relocations(elf, section):
    rel = elf.get_section_by_name(".rela" + section.name)
    if rel is not None:
        symbols = elf.get_section(rel["sh_link"])
        for entry in sorted(rel.iter_relocations(), key=lambda r: r["r_offset"]):
            symbol = symbols.get_symbol(entry["r_info_sym"])
            name = symbol.name or elf.get_section(symbol["st_shndx"]).name
            yield entry["r_offset"], entry["r_info_type"], entry["r_addend"], name, symbol


def walk_data(elf, objects, name, symbol, addend=0):
    """Collect data reached from text and its absolute relocations, stopping at method pointers."""
    idx = symbol["st_shndx"]
    if not isinstance(idx, int):
        return
    section = elf.get_section(idx)
    if not section.name.startswith((".rodata.", ".data.")):
        return
    pos = symbol["st_value"] + addend
    label = name if not addend else f"{name}+{addend}"
    if label in objects:
        return
    if section.name == ".rodata.str1.1" and not symbol["st_size"]:
        size = section.data().index(b"\0", pos) + 1 - pos
    else:
        size = symbol["st_size"] or section["sh_size"]
    value = section.data()[pos:pos + size]
    check(len(value) == size and size, "truncated static")
    edges = []
    objects[label] = {"hex": value.hex(), "edges": edges}
    for at, kind, add, child, sym in relocations(elf, section):
        check(kind == 1 and pos <= at <= pos + size - 8 and value[at-pos:at-pos+8] == bytes(8),
              "expected a complete R_X86_64_64 field")
        edges.append({"offset": at - pos, "symbol": child, "addend": add})
        walk_data(elf, objects, child, sym, add)


def extract_one(elf, symbol, data):
    name = symbol.name
    crate = "jsonrpsee_types" if name.startswith(SYMBOLS[0]) else "jsonrpsee_core"
    objects = data.setdefault(crate, {})
    text = elf.get_section(symbol["st_shndx"])
    check(symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_value"] == 0 and
          symbol["st_size"] == text["sh_size"] and text.name.startswith(".text.") and
          text.name.endswith(name), "expected a complete, independently named STT_FUNC")
    code = text.data()
    fields = []
    for off, kind, addend, label, ref in relocations(elf, text):
        check(kind in (2, 4, 9, 41, 42) and code[off:off + 4] == bytes(4), "unexpected code field")
        fields.append(dict(offset=off, width=4, type=kind, addend=addend, symbol=label))
        walk_data(elf, objects, label, ref)

    eh = elf.get_section_by_name(".eh_frame")
    fixups = {at: (kind, add, dest) for at, kind, add, dest, _ in relocations(elf, eh)}
    init, = [o for o, v in fixups.items() if v == (2, 0, text.name)]
    base = init - 8
    length = struct.unpack_from("<I", eh.data(), base)[0] + 4
    fde = eh.data()[base:base + length]
    check(len(fde) == length and struct.unpack_from("<I", fde, 12)[0] == len(code), "object FDE")
    table = elf.get_section_by_name(".gcc_except_table." + name)
    if table is not None:
        check(fde[16] == 4 and fixups.get(base + 17) == (2, 0, table.name), "object LSDA pointer")
        check(not list(relocations(elf, table)), "LSDA relocations")
    else:
        check(fde[16] == 0, "FDE augmentation")
    return dict(symbol=name, code=code.hex(), relocations=fields, fde_hex=fde.hex(),
                lsda_hex=table.data().hex() if table else "")


def extract(directory, binary, wanted):
    """Read only the object family of this link, even when Cargo retained older builds."""
    deps = directory / "release/deps"
    link = directory / "release" / binary
    executable, = [p for p in sorted(deps.glob(binary + "-????????????????")) if p.samefile(link)]
    found, objects = {}, {}
    for path in sorted(deps.glob(executable.name + ".*.rcgu.o")):
        if not any(s.encode() in path.read_bytes() for s in wanted):
            continue
        with path.open("rb") as f:
            elf = ELFFile(f)
            check(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object identity")
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                if not isinstance(symbol["st_shndx"], int):
                    continue
                for prefix in wanted:
                    if symbol.name.startswith(prefix):
                        check(prefix not in found, f"ambiguous object for {prefix}")
                        found[prefix] = extract_one(elf, symbol, objects)
    check(set(found) == set(wanted), "missing typed root")
    return dict(records=[found[s] for s in wanted], data=objects)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("target", type=Path)
    ap.add_argument("output", type=Path)
    args = ap.parse_args()
    doc = extract(args.target, "rpc_parse", SYMBOLS)
    args.output.write_text(json.dumps(doc, sort_keys=True, indent=1) + "\n")
