"""Place two authentic generic Rust families in the same compilation unit."""
from pathlib import Path
import json
import subprocess
import sys

ITEM=Path("research/work-items")
sys.path.insert(0,str(ITEM/"RE-009-i3910-row-link"))
from extract import ELFFile,require,section,word,sha


def source(extra):
    driver=(ITEM/"RE-009-node115-abci-root-node-drop/probe.rs").read_text(encoding="utf-8")
    enums=(ITEM/"RE-002-node115-elf-root-enums/enums.rs").read_text(encoding="utf-8")
    # Preserve the writer payload and the original slot types. Resolve the
    # two Error/Status spelling differences in the existing fields definition.
    fields=enums[enums.index("pub fn fields<"):enums.index('unsafe extern "Rust"')]
    fields=fields.replace("Status","Result<(), Error>").replace("Error::NoSlot","Error::Unseen2")
    root=driver[:driver.index("#[cfg(not(test))]")]
    use=[]
    for key in ("group","fields"):
        ns=range(1,60 if extra==2 and key=="group" else 11) if extra else range(2 if key=="group" else 1,10)
        use.extend(f"        {key}::<{n}> as *const ()," for n in ns)
    return root+"#[inline(never)]\n"+fields+"fn main() {\n    std::hint::black_box([\n"+"\n".join(use)+"\n    ]);\n}\n"


def read(path):
    with path.open("rb") as f:
        elf=ELFFile(f)
        require(elf["e_type"]=="ET_REL" and elf["e_machine"]=="EM_X86_64","platform")
        items=[]
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"]!="STT_FUNC" or not sym["st_size"]:
                continue
            kind=next((k for k in ("fields","group") if f"{len(k)}{k}" in sym.name),None)
            if kind is None or not sym.name.startswith("_ZN5probe"):
                continue
            raw=section(elf,sym)
            n=elf.get_section_index(".gcc_except_table."+sym.name)
            require(elf.get_section(n)["sh_addralign"]==4,"LSDA alignment")
            items.append(dict(**raw,kind=kind,text_index=sym["st_shndx"],lsda_index=n))
        if not items:
            return None
        ordered=sorted(items,key=lambda r:r["text_index"])
        lo,hi=ordered[0]["text_index"],ordered[-1]["lsda_index"]
        lsda=[i for i in range(lo,hi+1) if elf.get_section(i).name.startswith(".gcc_except_table.")]
        return dict(unit=path.name,items=ordered,tables=lsda)


def build(out):
    out.mkdir()
    profiles={}
    for extra in (0,1,2):
        for n in ((16,) if extra==2 else (2,16)):
            name=("scoped","expanded","extended")[extra]+str(n)
            root=out/name
            root.mkdir()
            p=root/"probe.rs"
            p.write_text(source(extra), encoding="utf-8")
            args=["rustc","+1.95.0","--edition=2024","-Copt-level=3","-Coverflow-checks=true",
                  "-Clto=thin",f"-Ccodegen-units={n}","--emit=obj","--out-dir",str(root),str(p)]
            subprocess.run(args,check=True)
            obs=[u for obj in sorted(root.glob("*.o")) if (u:=read(obj))]
            require(sum(len(u["items"]) for u in obs)==(17,20,69)[extra],"missing emitted functions")
            groups=[[r["lsda_index"] for r in u["items"]] for u in obs]
            require(groups==[u["tables"] for u in obs],"interleaved LSDA")
            profiles[name]=dict(units=obs,source_sha256=sha(p.read_bytes()))
            print(name,[(len(u["items"]),len(u["tables"])) for u in obs])
            for u in obs:
                print("sequence",[(r["kind"],len(r["body"])//2,len(r["lsda"])//2) for r in u["items"]])
    (out/"profiles.json").write_text(json.dumps(profiles,indent=2,sort_keys=True)+"\n", encoding="utf-8")


if __name__=="__main__":
    build(Path(sys.argv[1]))
