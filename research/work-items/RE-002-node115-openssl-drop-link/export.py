"""Export six unlinked post-ThinLTO sections and their RELA entries from the two source builds."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
from elftools.elf.elffile import ELFFile


def export(deps):
    image = bytearray()
    records = []
    for pattern, indices in [
        ("thinlto_sv1-*.thinlto_sv1.*-cgu.11.rcgu.o", [217, 259, 261]),
        ("thinlto_w3_alloy25-*.hyper-*.hyper.*-cgu.05.rcgu.o.rcgu.o", [3, 5, 7]),
    ]:
        f, = sorted(deps.glob(pattern))
        raw = f.read_bytes()
        elf = ELFFile(io.BytesIO(raw))
        if elf["e_type"] != "ET_REL" or elf["e_machine"] != "EM_X86_64":
            raise ValueError(f)
        table = elf.get_section_by_name(".symtab")
        for i in indices:
            s = elf.get_section(i)
            data = s.data()
            symbol, = [sym.name for sym in table.iter_symbols()
                       if sym["st_shndx"] == i and sym["st_size"] == len(data) and sym["st_value"] == 0]
            fields = []
            for r in elf.get_section_by_name(".rela"+s.name).iter_relocations():
                sym = table.get_symbol(r["r_info_sym"])
                name = sym.name or elf.get_section(sym["st_shndx"]).name
                if sym["st_value"] or r["r_info_type"] not in (4, 9) or r["r_addend"] != -4:
                    raise ValueError(name)
                fields.append([r["r_offset"], r["r_info_type"], name, r["r_addend"]])
            records.append(dict(unit=f.name, elf_sha256=sha256(raw).hexdigest(), section_index=i,
                                alignment=s["sh_addralign"], symbol=symbol, fields=fields, offset=len(image),
                                length=len(data), sha256=sha256(data).hexdigest()))
            image.extend(data)
    return {"source-fields.json": (json.dumps(records, indent=2)+"\n").encode(), "source-sections.bin": image}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in export(args.deps).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        elif (Path(__file__).resolve().parent / name).read_bytes() != data:
            raise ValueError(name)
        print(sha256(data).hexdigest(), name)
