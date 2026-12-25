"""Extract historical models again from fresh ET_REL only. No artifact input."""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import sys

P=Path(__file__).resolve().parent
ITEM=Path("research/work-items")
sys.path.insert(0,str(ITEM/"RE-009-i3910-rayon40"))
from objects import ELFFile,get,clean,require


def signature(row):
    return hashlib.sha256(json.dumps(row,separators=(",",":"),sort_keys=True).encode()).hexdigest()


def extract(family,built):
    spec=importlib.util.spec_from_file_location(family,ITEM/("RE-002-node115-elf-root-"+family)/"replay.py")
    module=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    bank=module.extract(built)
    requested=json.loads((P/"models.json").read_bytes())[family]
    templates={signature(m):m for m in bank}
    selected={num:templates[d] for num,d in requested.items()}
    symbols={}
    for i,m in selected.items():
        if family=="sets":
            group=built/f"{m['payload']}-{m['units']}"/"objects"
            full=module.extract_build(group,m["payload"])
            n=full.index({k:v for k,v in m.items() if k!="units"})
        elif family=="maps":
            n=i
        elif family=="enums":
            n=m["type"]
        else:
            n=[x for x in bank if x["payload"]==m["payload"]].index(m)
        symbols[i]=("map_" if family=="maps" else "root_")+str(n)
    sections={i:[] for i in selected}
    known={m["body"] for m in selected.values()}
    for file in sorted(built.glob("**/objects/*.o")):
        with file.open("rb") as fp:
            e=ELFFile(fp)
            require(e["e_machine"]=="EM_X86_64" and e["e_type"]=="ET_REL","Linux x86-64 object")
            for sym in e.get_section_by_name(".symtab").iter_symbols():
                if not re.fullmatch(r"(map|root)_\w+",sym.name) or not sym["st_size"]:
                    continue
                body=e.get_section(sym["st_shndx"]).data().hex()
                if body not in known:
                    continue
                value=get(e,sym)
                require(value.pop("body")==body,"full section")
                fields=value.pop("fields")
                value["symbols"]=[clean(s) for off,s,k,add in fields]
                value["build"]=str(file.parent.parent.relative_to(built))
                for i,m in selected.items():
                    if body!=m["body"]:
                        continue
                    if m.get("payload","") and not value["build"].startswith(m["payload"]):
                        continue
                    if "units" in m and not value["build"].endswith("-"+str(m["units"])):
                        continue
                    if sym.name!=symbols[i]:
                        continue
                    if [(o,k,d) for o,s,k,d in fields]!=[(f["offset"],f["kind"],f["addend"]) for f in m["fields"]]:
                        continue
                    sections[i].append(value)
    for i in selected:
        require(len(sections[i])==1,f"non-unique ELF {family} {i} {symbols[i]}")
        frames={(r["cie"],r["fde"][16:],r["lsda"]) for r in sections[i]}
        require(len(frames)==1,f"ambiguous frame {family} model {i}")
    print(family,len(bank),"compiler layouts",len(selected),"selected",sum(map(len,sections.values())),"sections")
    return {i:dict(model=selected[i],sections=sections[i]) for i in selected}


if __name__=="__main__":
    which,source,out=sys.argv[1:]
    records=extract(which,Path(source))
    Path(out).write_text(json.dumps(records,sort_keys=True,indent=2)+"\n")
