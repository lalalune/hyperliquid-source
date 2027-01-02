"""Keep entire unlinked Rust bodies and all actual RELA entries for the controls."""
import hashlib
import json
from pathlib import Path
import re
import sys
from elftools.elf.elffile import ELFFile

model = Path(sys.argv[1])
result = {}
for crate in ("hub", "localprobe"):
    obj, = sorted(model.glob("test." + crate + ".*rcgu.o"))
    with obj.open("rb") as fp:
        e = ELFFile(fp)
        if e["e_type"] != "ET_REL" or e["e_machine"] != "EM_X86_64":
            raise ValueError("compiler platform")
        syms = e.get_section_by_name(".symtab")
        for s in syms.iter_symbols():
            m = re.search(r"(upper|lower)_(three|user)$", s.name)
            if not m or s["st_info"]["type"] != "STT_FUNC":
                continue
            name = m.group()
            src = e.get_section(s["st_shndx"])
            b = src.data()
            if s["st_value"] or s["st_size"] != len(b):
                raise ValueError("not a full function")
            rela = e.get_section_by_name(".rela" + src.name)
            refs = []
            for r in rela.iter_relocations():
                t = syms.get_symbol(r["r_info_sym"])
                symbol = t.name or e.get_section(t["st_shndx"]).name
                refs.append([r["r_offset"], r["r_info_type"], r["r_addend"], symbol])
            result[name] = dict(crate=crate, symbol=s.name, binding=s["st_info"]["bind"],
                                body=b.hex(), length=len(b), fields=refs)
print(json.dumps({model.name: result}, sort_keys=True, separators=(",", ":")))
