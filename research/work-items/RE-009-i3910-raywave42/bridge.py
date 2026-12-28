"""Additional Rust type instantiation for the independently observable 41-byte owner."""
from collections import defaultdict
import importlib.util
import json
from pathlib import Path
import re
import sys
from elftools.elf.elffile import ELFFile

HERE=Path(__file__).resolve().parent
SOURCE=Path("research/work-items/RE-002-node115-elf-root-maps")


def extend(out):
    body=(SOURCE/"maps.rs").read_text(encoding="utf-8")
    split="\n}\n\n#[cfg(test)]\nmod tests"
    a,b=body.split(split)
    extra="\n    map_59: Leaf<[u8; 20], 0>, Leaf<[u8; 21], 1>;"
    (out/"maps.rs").write_text(a+extra+split+b, encoding="utf-8")
    source=SOURCE.parent/"RE-002-node115-elf-root-visitors"/"visitors.rs"
    base=source.read_text(encoding="utf-8").split("row!(visit_0,")[0]
    row="row!(visit_0, 64, align(8), { f1: Leaf<[u64; 2], 1>, f0: Leaf<[u64; 4], 0>, f2: Leaf<[u64; 2], 2> }, f0 f1 f2);"
    (out/"visitors.rs").write_text(base+row+"\n", encoding="utf-8")


def inspect(out):
    spec=importlib.util.spec_from_file_location("maps",SOURCE/"replay.py")
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    bank=mod.extract(out)
    assert len(bank)==60
    records=[]
    for p in sorted((out/"objects").glob("*.o")):
        with p.open("rb") as fp:
            elf=ELFFile(fp)
            tab=elf.get_section_by_name(".symtab")
            entries=[]
            for sym in tab.iter_symbols():
                if not sym["st_size"] or not re.fullmatch("map_[0-9]+",sym.name):
                    continue
                addr=sym["st_shndx"]
                data=elf.get_section(addr)
                refs=[]
                for r in elf.get_section_by_name(".rela"+data.name).iter_relocations():
                    target=tab.get_symbol(r["r_info_sym"])
                    k=target["st_shndx"]
                    if isinstance(k,int) and elf.get_section(k).name.startswith(".data.rel.ro"):
                        refs.append((r["r_offset"],k))
                assert len(refs)==3
                entries.append((addr,sym.name,[q for _,q in sorted(refs)]))
            if entries:
                records.append(sorted(entries))
    row=extract_row(out)
    return dict(models={i:bank[i] for i in (9,59)},sections=sorted(records),row=row)


def extract_row(out):
    source=SOURCE.parent/"RE-002-node115-elf-root-visitors"/"replay.py"
    spec=importlib.util.spec_from_file_location("visitors",source)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE=out
    row,=mod.extract(out/"visitors.o")
    return row


if __name__=="__main__":
    why,path=sys.argv[1:]
    out=Path(path)
    if why=="extend":
        extend(out)
    elif why=="observe":
        print(json.dumps(inspect(out),indent=2,sort_keys=True))
    else:
        raise ValueError("phase")
