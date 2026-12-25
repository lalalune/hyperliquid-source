"""Rust object graph. Keep the local and ThinLTO shared names distinct."""
from pathlib import Path
import json
import re
import sys

ITEM=Path("research/work-items")
sys.path.insert(0,str(ITEM/"RE-009-i3910-rayon40"))
from objects import ELFFile,get,require


def read(root):
    out={}
    for path in sorted(root.glob("*.o")):
        with path.open("rb") as f:
            elf=ELFFile(f)
            table=elf.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"]:
                    continue
                if ("5probe5group" not in sym.name and
                        "drop_in_place$LT$core..option..Option$LT$probe..Node$GT$$GT$" not in sym.name):
                    continue
                entry=get(elf,sym)
                key=entry["symbol"]
                require(key not in out,"duplicate definition")
                entry["translation_unit"]=path.name
                out[key]=entry
    return out


if __name__=="__main__":
    out=read(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(out,indent=2,sort_keys=True)+"\n")
    print("payload symbols",len(out),sorted(len(x["body"])//2 for x in out.values()))
