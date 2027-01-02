"""Export the three original sv1 source sections underlying the 205-byte Wave 4 candidate."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile

FIRST = "_ZN42_$LT$$RF$T$u20$as$u20$core..fmt..Debug$GT$3fmt17h3406af08d1dd292dE"


def extract(path, symbol):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        table = elf.get_section_by_name(".symtab")
        sym, = [s for s in table.get_symbol_by_name(symbol) if s["st_shndx"] != "SHN_UNDEF"]
        section = elf.get_section(sym["st_shndx"])
        data = section.data()
        if sym["st_value"] or sym["st_size"] != len(data):
            raise ValueError(symbol)
        rela = elf.get_section_by_name(".rela"+section.name)
        rows = [[r["r_offset"], r["r_info_type"], table.get_symbol(r["r_info_sym"]).name, r["r_addend"]]
                for r in rela.iter_relocations()]
        return dict(unit=path.name, symbol=symbol, section=sym["st_shndx"], alignment=section["sh_addralign"],
                    size=len(data), sha256=sha256(data).hexdigest(), relocations=rows)


def witness(folder):
    def unit(number):
        path, = sorted(folder.glob(f"thinlto_sv1-*.thinlto_sv1.*-cgu.{number:02d}.rcgu.o"))
        return path
    fmt = extract(unit(11), FIRST)
    table = extract(unit(6), fmt["relocations"][1][2])
    adapter = extract(unit(10), table["relocations"][0][2])
    return [fmt, table, adapter]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps", type=Path)
    args = parser.parse_args()
    print(json.dumps(witness(args.deps), indent=2))
