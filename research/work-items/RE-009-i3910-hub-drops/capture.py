"""Extract owner collector sections from a private offline build. No target required."""
import hashlib
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile


def extract(deps):
    out = {}
    classes = {(False, 400): 43, (False, 370): 44, (True, 288): 45}
    for obj in sorted(deps.glob("*hub_owners-*.o")):
        with obj.open("rb") as f:
            if f.read(4) != b"\x7fELF":
                continue
            f.seek(0)
            elf = ELFFile(f)
            assert elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64"
            for idx, sec in enumerate(elf.iter_sections()):
                key = classes.get((obj.name.startswith("evm_"), sec["sh_size"]))
                if not key or not sec.name.startswith(".text.") or "9from_iter" not in sec.name:
                    continue
                assert str(key) not in out
                rela = elf.get_section_by_name(".rela" + sec.name)
                assert rela["sh_info"] == idx and rela.is_RELA()
                symtab = elf.get_section(rela["sh_link"])
                fields = []
                for r in rela.iter_relocations():
                    sym = symtab.get_symbol(r["r_info_sym"])
                    name = sym.name or elf.get_section(sym["st_shndx"]).name
                    fields.append([r["r_offset"], r["r_info_type"], r["r_addend"], name])
                out[str(key)] = dict(symbol=sec.name[6:], file=obj.name, raw=sec.data().hex(),
                                     object_sha256=hashlib.sha256(obj.read_bytes()).hexdigest(),
                                     fields=fields)
    assert set(out) == {"43", "44", "45"}
    return out


if __name__ == "__main__":
    print(json.dumps(extract(Path(sys.argv[1])), indent=2, sort_keys=True))
