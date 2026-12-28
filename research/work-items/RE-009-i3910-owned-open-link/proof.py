"""Freeze the genuine post-ThinLTO caller, four immediate helpers and their linked callsites."""
import json
import os
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.dont_write_bytecode = True
root = Path(os.environ["REPO"]).resolve()
prior = Path(os.environ.get("PRIOR", root / "research/work-items/RE-009-i3910-owned-reference"))
sys.path.insert(0, str(prior))
from capture import inspect
from compiler import check, digest, fields


def write(name, data):
    Path(name).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def functions(folder):
    """Only compiler-defined Rust subjects from this bin's post-ThinLTO units."""
    for path in sorted(folder.glob("core_open.core_open.*.rcgu.o")):
        with path.open("rb") as f:
            elf = ELFFile(f)
            check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_REL", "object")
            for symbol in elf.get_section_by_name(".symtab").iter_symbols():
                name = symbol.name
                if symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                    continue
                if not any(s in name for s in ("9OwnedHome4open", "8open_raw17h", "9from_iter17h",
                                               "10dying_next17h", "io..error..Error$GT$17h")):
                    continue
                section = elf.get_section(symbol["st_shndx"])
                p, n = symbol["st_value"], symbol["st_size"]
                code = section.data()[p:p+n]
                relas = [[a, k, add, (label or sec.name).removeprefix(".text.")]
                         for a, k, add, label, sec, _ in fields(elf, section, p, n)]
                yield name, dict(text=code.hex(), sha256=digest(code), fields=sorted(relas),
                                 unit=path.name)


def capture(folder):
    # Locate by Rust names and real ET_REL relocations. Do not inspect the node.
    candidates = list(functions(folder))
    parent, = [name for name, _ in candidates if "9OwnedHome4open" in name]
    selected = {}
    def keep(name):
        value, = [r for sym, r in candidates if sym == name]
        selected[name] = value
        return value
    op = keep(parent)
    for needle in ("10dying_next17h", "io..error..Error$GT$17h", "8open_raw17h", "spec_from_iter..SpecFromIter"):
        child, = {sym for _, k, _, sym in op["fields"] if k == 4 and needle in sym}
        keep(child)

    # Preserve the linked bytes as well. Verify the six edges in the actual
    # inspection ELF so a helper from some different link cannot be selected.
    binary = folder / "core_open"
    with binary.open("rb") as f:
        elf = ELFFile(f)
        check(elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN", "inspection PIE")
        symbols = list(elf.get_section_by_name(".symtab").iter_symbols())
        for name, node in selected.items():
            symbol, = [s for s in symbols if s.name == name]
            section = elf.get_section(symbol["st_shndx"])
            a, n = symbol["st_value"], symbol["st_size"]
            pos = a - section["sh_addr"]
            code = section.data()[pos:pos+n]
            check(len(code)*2 == len(node["text"]), "symbol extent")
            node.update(address=a, linked=code.hex())
            print(folder.name, name, len(code), node["sha256"])
    for offset, k, add, label in op["fields"]:
        if label in selected:
            code = bytes.fromhex(op["linked"])
            check(k == 4 and add == -4 and code[offset-1] == 0xe8, "PLT32 call")
            dst = op["address"] + offset + 4 + struct.unpack_from("<i",code,offset)[0]
            check(dst == selected[label]["address"], "linked callee")
    return {"elf_sha256":digest(binary.read_bytes()), "nodes":selected}


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    write("objects.json", inspect(folder, "open"))
    write("calls.json", capture(folder))
