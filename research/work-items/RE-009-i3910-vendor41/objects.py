"""Read complete post-ThinLTO sections and compiler-side symbols without node data."""

from pathlib import Path
from io import BytesIO
import json
import re
import struct
import sys
import tarfile


from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-009-i3910-row-link")
from extract import one, require, word, section
sys.path.pop(0)


def data(archive):
    if archive.is_dir():
        for mode in sorted(q.name for q in sorted(archive.glob("cgu*"))):
            for path in sorted((archive/mode).glob("*.o")):
                yield str(path.relative_to(archive)), path.read_bytes()
    else:
        with tarfile.open(archive) as t:
            for member in sorted(t,key=lambda m:m.name):
                if member.isfile() and member.name.endswith(".o"):
                    yield member.name, t.extractfile(member).read()


def refs(elf, name):
    table = elf.get_section_by_name(".rela"+name)
    if not table:
        return []
    symbols = elf.get_section(table["sh_link"])
    out = []
    for r in table.iter_relocations():
        target = symbols.get_symbol(r["r_info_sym"])
        out.append([r["r_offset"], target.name or elf.get_section(target["st_shndx"]).name,
                    r["r_info_type"], r["r_addend"]])
    return sorted(out)


def get(elf, s):
    sec = elf.get_section(s["st_shndx"])
    exported = sec.data()
    require(len(exported) == s["st_size"] and s["st_value"] == 0, "whole section")
    obj = dict(symbol=s.name, body=exported.hex(), fields=refs(elf, sec.name))
    for off, _, kind, addend in obj["fields"]:
        require(((kind in (2, 4, 9, 22) and addend in (-4,-2,896)) or (kind == 23 and addend in (0, 8))) and exported[off:off+4] == bytes(4), "nonzero RELA")
    if elf.get_section_by_name(".gcc_except_table."+s.name):
        if sec.name == ".text."+s.name:
            return section(elf, s)
        require(sec.name == ".text.unlikely."+s.name, "LSDA section")
        ls = ".gcc_except_table."+s.name
        eh = elf.get_section_by_name(".eh_frame").data()
        table = refs(elf, ".eh_frame")
        pos = one(off-8 for off,n,k,a in table if n == sec.name and k == 2 and a == 0)
        cie = pos+4-word(eh, pos+4)
        require([pos+17,ls,2,0] in table and [cie+19,"DW.ref.rust_eh_personality",2,0] in table and
                not refs(elf, ls), "cold frame relocations")
        return dict(**obj, cie=eh[cie:cie+4+word(eh,cie)].hex(), fde=eh[pos:pos+4+word(eh,pos)].hex(),
                    lsda=elf.get_section_by_name(ls).data().hex())
    eh = elf.get_section_by_name(".eh_frame").data()
    pos = one(off-8 for off,n,k,a in refs(elf, ".eh_frame") if n == sec.name and k == 2 and a == 0)
    cie = pos+4-word(eh, pos+4)
    require(eh[pos+16] == 0, "expected simple CFI")
    return dict(**obj, cie=eh[cie:cie+4+word(eh, cie)].hex(), fde=eh[pos:pos+4+word(eh, pos)].hex(), lsda="")


# Symbol suffixes distinguish co-emitted generic instantiations. The extraction
# checks complete sections and the named edge between each pair.
SELECTION = {
    "base64": (1376,"fast_portable..FastPortable"),
    "tree_drop": (255,"256e63e856326606"),
    "sort": (335,"3ad5087738c91c72"),
    "sort_drift": (1579,"6674adf233988239"),
    "sort_cleanup": (86,"54042a4a761e3ea1"),
    "sort_drop": (1094,"6d2ba0210786a4b6"),
    "sort_parent": (420,"ccd47d45ab709458"),
    "sort_bulk": (2300,"29c2a0197b1c98ed"),
    "sort_insert": (178,"c436bbadaa9cd03e"),
    "median": (195,"050ac414f0745f78"),
    "scratch": (1330,"19d9d295a8b2fe1d"),
    "dying": (938,"a8596513f3bcc761"),
    "debug": (205,"2f8322138fb1ba56"),
    "debug_path_control": (205,"e0b6013f83da0807"),
    "string_fmt": (20,"bc6509349c0fff64"),
    "error": (177,"6fca8ffd36a1d624"),
    "strings": (214,"16769d48c7aeda12"),
    "names_fold": (273,"c78b9f77110f1983"),
    "names_drop": (123,"62d11d3c9f18d8a1"),
    "vec_guard": (172,"fb1ef89315a16380"),
    "once": (69,"86936111fb6ca9c4"),
    "tree_direct": (415,"c8887367945eb995"),
    "tree_vec": (340,"ee7d050e936fdae2"),
    "tree_bulk": (2168,"a1a04cc39183ec20"),
    "tree_insert": (300,"2f00e4e00f2a38dd"),
    "tree_sort": (292,"5eb7630f0317724f"),
    "tree_cleanup": (136,"40f60302b029ba17"),
}
EDGES = {
    "tree_drop": {105:"dying",178:"dying"},
    "tree_direct": {75:"tree_vec",250:"tree_bulk",350:"tree_insert",383:"tree_sort",403:"tree_cleanup"},
    "tree_vec": {303:"tree_cleanup"},
    "tree_sort": {280:"tree_cleanup"},
    "sort_parent": {185:"sort_bulk",229:"sort_drop",292:"sort_insert",325:"sort",343:"sort_cleanup"},
    "sort": {201:"sort_drift",218:"sort_drop",317:"sort_cleanup"},
    "strings": {144:"names_fold",202:"names_drop"},
    "reserve": {57:"finish"},
    "pairs": {538:"guard_reserve",586:"guard",596:"guard_vec",621:"guard"},
}


def strip(name):
    return re.sub(r"\.llvm\.[0-9]+$","",name.removeprefix(".text.unlikely.").removeprefix(".text."))


def clean(name):
    name = re.sub(r"\.llvm\.[0-9]+$", "", name)
    return re.sub(r"(?<=anon\.)[0-9a-f]{32}\.", "private.", name)


def normalize(obj):
    return dict(obj, symbol=clean(obj["symbol"]),
                fields=[[o,clean(n),k,a] for o,n,k,a in obj["fields"]])


def select(archive, group, spec):
    found, defs, local = {},{},{}
    for filename,raw in data(archive):
        if filename.split("/")[0]!=group:
            continue
        elf=ELFFile(BytesIO(raw))
        require(elf["e_type"]=="ET_REL" and elf["e_machine"]=="EM_X86_64", "unexpected compiler input")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            idx=s["st_shndx"]
            if not isinstance(idx,int):
                continue
            if s.name and s.name.startswith("anon."):
                defs[s.name]=(elf,elf.get_section(idx))
            if s["st_info"]["type"]!="STT_FUNC":
                continue
            for role,(n,token) in spec.items():
                if role in ("guard","guard_vec") and "-cgu.09." not in filename: continue
                if n!=s["st_size"] or token not in s.name:
                    continue
                obj=normalize(get(elf,s))
                if role in found:
                    # LLVM can emit duplicate local aliases. Keep the identical
                    # template, disallow different RELAs or section shapes.
                    require((obj["body"],obj["fields"])==(found[role]["body"],found[role]["fields"]),
                            "ambiguous object "+role)
                    continue
                found[role]=obj
                local[role]=(elf,s)
    require(found.keys()==spec.keys(),"missing "+str(spec.keys()-found.keys()))
    if "base64" in found:
        for key,offset in (("debug",84),("debug_path_control",84),("error",59),
                           ("once",44),("once",51),("error",23),("error",52),
                           *(("base64",off) for off,_,kind,_ in found["base64"]["fields"] if kind==2)):
            elf,s=local[key]
            name=one(n for o,n,k,a in refs(elf,elf.get_section(s["st_shndx"]).name) if o==offset)
            if name in defs:
                elf,sec=defs[name]
            else:
                sec=elf.get_section_by_name(name)
            require(sec, "unavailable local data")
            b=sec.data()
            edges=refs(elf,sec.name)
            block=dict(body=b.hex(),fields=[[o,clean(n),k,a]for o,n,k,a in edges])
            if key=="base64" or (key=="once" and offset==51):
                o,n,k,a=one(edges)
                require((o,k)==(0,1) and len(b)==24 and not any(b[:8]), "Location")
                sub=defs[n][1] if n in defs else elf.get_section_by_name(n)
                size,line,col=struct.unpack("<QII",b[8:])
                path=sub.data()[a:a+size].decode()
                if key=="base64":
                    path=path[path.index("base64-0.20.0/"):]
                    # Catalogue paths have a distinct vendor prefix. Preserve
                    # the source suffix and both coordinates.
                    block=dict(path=path,line=line,col=col)
                else:
                    block.update(path=path,line=line,col=col)
            found[key].setdefault("data",{})[str(offset)]=block
    return found


def export(props,compact,guards):
    result=select(props,"cgu16",SELECTION)
    result.update(select(compact,"cgu2",{
        "reserve":(111,"do_reserve_and_handle"),
        "finish":(120,"finish_grow")}))
    result.update(select(guards,"cgu13",{
        "pairs":(639,"e766896546e97523"),
        "guard":(157,"af89c1f67d63f980"),
        "guard_vec":(172,"64f4ad7ae0fbebad"),
        "guard_reserve":(142,"5dc8e9a743e6bff4")}))
    for parent,targets in EDGES.items():
        f={off:strip(name) for off,name,_,_ in result[parent]["fields"]}
        for off,key in targets.items():
            require(strip(result[key]["symbol"])==f[off], f"{parent}+{off} -> {key}")
    require(result["debug"]["data"]["84"]==result["error"]["data"]["59"],"shared string table")
    require(result["debug_path_control"]["data"]["84"]!=result["error"]["data"]["59"],"wrong Debug")
    return result


if __name__=="__main__":
    json.dump(export(*map(Path,sys.argv[1:])),sys.stdout,sort_keys=True,indent=2)
    print()

