"""Extract complete Rust caller, two-slot method and marker controls."""
from pathlib import Path
import json
import sys

ITEM=Path("research/work-items")
sys.path.insert(0,str(ITEM/"RE-009-i3910-rayon40"))
from objects import ELFFile,get,require


def read(path):
    out={}
    for obj in sorted(path.glob("*.o")):
        with obj.open("rb") as f:
            elf=ELFFile(f)
            table=elf.get_section_by_name(".symtab")
            for s in table.iter_symbols():
                if s["st_info"]["type"]!="STT_FUNC" or not s["st_size"]:
                    continue
                if s.name in ("paired","caller") or "Marker" in s.name or "4pair5group" in s.name:
                    require(s.name not in out,"duplicate definition")
                    out[s.name]=dict(get(elf,s),translation_unit=obj.name)
    require(len(out)==(5 if path.name.endswith("outlined") else 3),"compiler outputs")
    return out


if __name__=="__main__":
    root=Path(sys.argv[1])
    out={}
    for path in sorted(p for p in root.iterdir() if p.is_dir()):
        syms=read(path)
        print(path.name,"(bytes,RELA)",[(len(x["body"])//2,len(x["fields"])) for x in syms.values()])
        out[path.name]=syms
    (root/"inline.json").write_text(json.dumps(out,indent=2,sort_keys=True)+"\n", encoding="utf-8")
