"""Compile existing Rust collection models with generic and exported entries."""
from collections import Counter
import json
from hashlib import sha256
from pathlib import Path
import re
import struct
import subprocess
import sys

from elftools.elf.elffile import ELFFile


def modified(src,kind):
    # Leave the pre-existing public wrappers, also retain their generic function.
    if kind=="maps":
        clause="fn visit(&self, out: &mut Node)"
    else:
        clause="fn root(&self, out: &mut Node)"
    s,n=re.subn(r"#\[inline\(always\)\](\s+)"+re.escape(clause),
                lambda m:"#[inline(never)]"+m[1]+clause,src)
    if n!={"maps":1,"sets":1,"lists":2}[kind]:
        raise ValueError("source shape")
    # Distinct nominal twenty-byte keys of the same ABI.
    if kind=="maps":
        where="\n}\n\n#[cfg(test)]\nmod tests"
        rows=[f"    map_{100+i}: Leaf<[u8; 20], {10+i}>, Leaf<[u64; {2+i}], 1>;" for i in range(6)]
    elif kind=="sets":
        where="\n}\n\n#[cfg(all(test, not(small_payload)))]"
        rows=[f"    root_{100+i}, size_{100+i}: BTreeSet<Leaf<[u8; 20], {10+i}>>;" for i in range(6)]
    else:
        where="\n}\n\n#[cfg(small_payload)]"
        rows=[f"    root_{100+i}, size_{100+i}: Index<HVK<Leaf<[u8; 20], {10+i}>, Leaf<[u64; {2+i}], 1>>, 2>;" for i in range(6)]
    if s.count(where)!=1:
        raise ValueError("macro "+kind)
    return s.replace(where,"\n"+"\n".join(rows)+where)


def observe(path,bank):
    with path.open("rb") as f:
        elf=ELFFile(f)
        symbols=elf.get_section_by_name(".symtab")
        types={}
        entries=[]
        for s in symbols.iter_symbols():
            if s["st_info"]["type"]!="STT_FUNC" or not s["st_size"]:
                continue
            pos=s["st_shndx"]
            section=elf.get_section(pos)
            relas=elf.get_section_by_name(".rela"+section.name)
            if not relas:
                continue
            refs=[]
            for r in relas.iter_relocations():
                key=symbols.get_symbol(r["r_info_sym"])["st_shndx"]
                if not isinstance(key,int) or r["r_info_type"]!=2:
                    continue
                leaf=elf.get_section(key)
                if not leaf.name.startswith(".data.rel.ro") or leaf["sh_size"]!=40:
                    continue
                reloc=elf.get_section_by_name(".rela"+leaf.name)
                if not reloc or {r["r_offset"] for r in reloc.iter_relocations()}!={24,32}:
                    continue
                if r["r_addend"]!=-4:
                    raise ValueError("descriptor address")
                types[key]=struct.unpack_from("<QQ",leaf.data(),8)
                refs.append([r["r_offset"],key])
            if len(refs)>=2:
                body=section.data()
                digest=sha256(body).hexdigest()
                if len(body)!=s["st_size"] or s["st_value"]!=0:
                    raise ValueError("compiler extent")
                calls=sorted([r["r_offset"],r["r_info_type"],r["r_addend"]] for r in relas.iter_relocations())
                if any(body[i:i+4]!=bytes(4) for i,j,k in calls):
                    raise ValueError("compiler operand")
                if bank.setdefault(digest,[body.hex(),calls])!=[body.hex(),calls]:
                    raise ValueError("distinct RELA shapes")
                entries.append([pos,s.name,s["st_size"],sorted(refs),digest])
        if not entries:
            return None
        seq=list(dict.fromkeys(x for _,name,n,refs,digest in sorted(entries) for o,x in refs))
        return dict(translation_unit=path.name,consumers=sorted(entries),layouts=types,first_use=seq,
                    inversions=sum(a>b for i,a in enumerate(seq) for b in seq[i+1:]))


def build(d):
    flags=["rustc","+1.95.0","--edition=2024","-Copt-level=3","-Coverflow-checks=true","-Aunexpected_cfgs"]
    bank={}
    templates={}
    for kind in ("maps","sets","lists"):
        source=Path("research/work-items/RE-002-node115-elf-root-"+kind)
        original=source/(kind+".rs")
        gen=d/(kind+".rs")
        gen.write_text(modified(original.read_text(encoding="utf-8"),kind), encoding="utf-8")
        counts=(2,3,4,5,6,7,8,12,16) if kind=="sets" else (3,16)
        for n in counts:
            for mode,path in [("exported",original),("generic",gen)]:
                if mode=="exported" and n not in (3,16):
                    continue
                label=f"{kind}-{n}-{mode}"
                out=d/label
                out.mkdir()
                args=flags+[f"-Ccodegen-units={n}"]
                subprocess.run(args+["--crate-name","root","--out-dir",out,source/"root.rs"],check=True)
                subprocess.run(args+["-Clto=thin","--extern",f"root={out}/libroot.rlib","--emit=obj",
                                     "--out-dir",out,path],check=True)
                group=[x for p in sorted(out.glob("*.o")) if (x:=observe(p,templates))]
                if not group:
                    raise ValueError("no "+label)
                bank[label]=group
                print(label,"objects (functions, tables, inversions)",[
                    (len(x["consumers"]),len(x["first_use"]),x["inversions"]) for x in group],flush=True)
    return dict(templates=templates,profiles=bank)


if __name__=="__main__":
    d=Path(sys.argv[1])
    d.mkdir()
    result=build(d)
    (d/"order.json").write_text(json.dumps(result,indent=2,sort_keys=True)+"\n", encoding="utf-8")
