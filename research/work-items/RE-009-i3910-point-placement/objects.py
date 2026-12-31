"""RE-009 #3910. Extract the selected compiler sections and exception data."""
import argparse
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent


def require(condition, why):
    if not condition:
        raise ValueError(why)


def word(buf, at):
    return struct.unpack_from("<i", buf, at)[0]


def frame(buf, at):
    return buf[at:at+4+word(buf, at)]


def canonical(name):
    # Omit build-path-dependent crate hashes from labels only.
    return re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.[0-9]+)?$", "", name)


def selected(paths, token, size):
    hits = []
    for path in sorted(paths):
        with path.open("rb") as stream:
            if stream.read(4) != b"\x7fELF":
                continue
            stream.seek(0)
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if (sym["st_info"]["type"] == "STT_FUNC" and (sym.name == token if token == "route" else token in sym.name)
                        and sym["st_size"] == size):
                    hits.append(extract(elf, sym))
    result, = hits
    return result


def extract(elf, sym):
    section = elf.get_section(sym["st_shndx"])
    name = section.name
    require(name in (".text."+sym.name, ".text.unlikely."+sym.name)
            and sym["st_value"] == 0 and len(section.data()) == sym["st_size"], "FUNC extent")

    def refs(sec):
        table = elf.get_section_by_name(".rela" + sec)
        syms = elf.get_section(table["sh_link"])
        out = {}
        for rel in table.iter_relocations():
            s = syms.get_symbol(rel["r_info_sym"])
            label = s.name or elf.get_section(s["st_shndx"]).name
            off = rel["r_offset"]
            require(off not in out, "duplicate relocation")
            out[off] = (label, rel["r_info_type"], rel["r_addend"])
        return out

    rels = refs(name)
    edges = refs(".eh_frame")
    eh = elf.get_section_by_name(".eh_frame").data()
    pos, = (n-8 for n, v in edges.items() if v == (name, 2, 0))
    cie = pos + 4 - word(eh, pos+4)
    ls = ".gcc_except_table." + sym.name
    if eh[pos+16] == 4:
        require(edges[pos+17] == (ls, 2, 0)
                and edges[cie+19] == ("DW.ref.rust_eh_personality", 2, 0),
                "exception metadata relocations")
        lsda = elf.get_section_by_name(ls).data()
        require(not elf.get_section_by_name(".rela"+ls), "unplaced exception-table field")
    else:
        require(eh[pos+16] == 0 and eh[cie+9:cie+12] == b"zR\0" and "EvmTxLookup" in sym.name,
                "plain exception frame")
        lsda = b""
    fields = []
    for off, (label, kind, addend) in sorted(rels.items()):
        label = re.sub(r"\.Lanon\.[a-f0-9]{32}\.", ".Lanon.", canonical(label))
        fields.append([off, label, kind, addend])
    if "rpc_index5index17" in sym.name:
        for left, right in ((0x27, 0x3c), (0x118, 0x127)):
            require(rels[left] == rels[right], "different full relocation symbols")
    result = dict(symbol=canonical(sym.name), body=section.data().hex(), fields=fields,
                  fde=frame(eh, pos).hex(), cie=frame(eh, cie).hex(),
                  lsda=lsda.hex())
    # Retain the entire RELA vector, including the nested dispatch bias.
    dispatch = ".rodata."+sym.name
    if elf.get_section_by_name(dispatch):
        cells = elf.get_section_by_name(dispatch).data()
        refs_by_off = refs(dispatch)
        require(cells == bytes(len(cells)) and set(refs_by_off) == set(range(0, len(cells), 4))
                and all(v[:2] == (name, 2) for v in refs_by_off.values()), "PC32 cells")
        result["dispatch"] = [refs_by_off[i][2] for i in range(0, len(cells), 4)]
    if "async_reader5block28" in sym.name:
        label, kind, addend = rels[0x63]
        pair = elf.get_section_by_name(label).data()
        require((kind, addend) == (2, -4) and pair == bytes(8)+struct.pack("<Q", 17),
                "poll task name")
        ref, = refs(label).items()
        off, (text, kind, addend) = ref
        require((off, kind, addend) == (0, 1, 0), "absolute task reference")
        result["task"] = dict(pair=pair.hex(), name=elf.get_section_by_name(text).data().hex())
    if "EvmTxLookup" in sym.name:
        for off, key in [(0x7c, "block"), (0xb9, "index")]:
            literal, kind, addend = rels[off]
            require((kind, addend) == (2, -4), "serializer field")
            result[key] = elf.get_section_by_name(literal).data().hex()
    if "rpc_index5index17" in sym.name:
        name, kind, addend = rels[0x59]
        require((kind, addend) == (2, -4), "receipts name")
        result["writer"] = elf.get_section_by_name(name).data().hex()
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--record", action="store_true")
    a = parser.parse_args()
    out = {}
    for key, pattern, token, length in [
        ("lookup", "lookup/limited/libcode.code.*.rcgu.o", "EvmTxLookup$GT$9serialize17", 274),
        ("forward", "forward/route.route.*.rcgu.o", "route", 406),
        ("poll", "linked/block_join.block_join.*.rcgu.o", "async_reader5block28", 967),
        ("point", "pt1/*node115_archive_block*.rcgu.o", "BlockReader5point17", 394),
        ("group", "join-build/release/deps/*.rpc_index.*.rcgu.o", "9rpc_index5index17", 326),
        ("join", "join-build/release/deps/*.task_failure.*.rcgu.o", "10join_error17", 227),
        ("route4", "route-build/release/deps/*.rt.*.rcgu.o", "Route$LT$4_usize", 153),
        ("route8", "route-build/release/deps/*.rt.*.rcgu.o", "Route$LT$8_usize", 153),
        ("decode", "decoded/16/*.rcgu.o", "13decode_stored17", 398),
    ]:
        out[key] = selected(a.root.glob(pattern), token, length)
    contents = json.dumps(out, indent=2, sort_keys=True) + "\n"
    path = HERE/"objects.json"
    if a.record:
        path.write_text(contents)
    else:
        require(contents == path.read_text(), "stale object comparison")
    print("PASS", len(out), "compiler objects and exception records")

