"""Extract the complete compiler models and every rustc slot-drop specialization."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import sys

ITEM=Path("research/work-items")
sys.path.insert(0,str(ITEM/"RE-009-i3910-rayon40"))
from objects import ELFFile,get,clean,require

ROOT=ITEM/"RE-002-node115-elf-root-groups"
spec=importlib.util.spec_from_file_location("groups",ROOT/"replay.py")
mod=importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def symbols(built):
    models=mod.extract(built)
    by_model={}
    cleanup={}
    candidates={}
    for kind in ("large","small"):
        for path in sorted((built/kind).glob("*.o")):
            with path.open("rb") as fp:
                elf=ELFFile(fp)
                require(elf["e_type"]=="ET_REL" and elf["e_machine"]=="EM_X86_64","wrong platform")
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    name=sym.name
                    if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"]:
                        continue
                    main="6groups5group" in name
                    if not main and not ("drop_in_place" in name and "groups" in name):
                        continue
                    item=get(elf,sym)
                    key=clean(name)
                    item["symbol"]=key
                    for r in item["fields"]:
                        r[1]=clean(r[1])
                    if main:
                        i,=[j for j,m in enumerate(models) if m["payload"]==kind and m["body"]==item["body"]]
                        require(i not in by_model,"duplicate model")
                        fields=[(f["offset"],f["kind"],f["addend"]) for f in models[i]["fields"]]
                        require(fields==[(o,k,d) for o,s,k,d in item["fields"]],"field metadata")
                        item.pop("body")
                        by_model[i]=item
                    else:
                        candidates.setdefault(kind,{})[key]=item
    require(len(by_model)==20,"missing model")
    for kind in ("large","small"):
        refs={s.removeprefix(".text.") for i,m in enumerate(models) if m["payload"]==kind
              for f,(o,s,k,d) in zip(m["fields"],by_model[i]["fields"],strict=True) if f["role"]=="drop"}
        require(refs<=set(candidates.get(kind,{})),"missing emitted cleanup")
        cleanup[kind]=sorted(refs)
    return dict(models=models,sections=by_model,called=cleanup,cleanup=candidates)


if __name__=="__main__":
    bank=symbols(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(bank,indent=2,sort_keys=True)+"\n")
    print("models",len(bank["models"]),"callee counts",{k:len(x) for k,x in bank["called"].items()})
