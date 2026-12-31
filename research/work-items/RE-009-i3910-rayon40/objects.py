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


def data(archive):
    if archive.is_dir():
        for mode in ("users", "collects", "lists", "folds", "joins", "joins48", "fold48"):
            for path in sorted((archive/mode).glob("*.o")):
                yield str(path.relative_to(archive)), path.read_bytes()
    else:
        with tarfile.open(archive) as t:
            for member in t:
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
        require(((kind in (2, 4, 9, 22) and addend == -4) or (kind == 23 and addend in (0, 8))) and exported[off:off+4] == bytes(4), "nonzero RELA")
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

def clean(n):
    """Discard only unstable LLVM/private symbol hash labels."""
    n = re.sub(r"\.llvm\.\d+$", "", n)
    return re.sub(r"(?<=anon\.)[0-9a-f]{32}\.", "private.", n)


def select(archive):
    sections = {}
    for filename, raw in data(archive):
        group = filename.split("/")[0]
        elf = ELFFile(BytesIO(raw))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "wrong object")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            n, size = s.name, s["st_size"]
            key = None
            if group == "users" and ("6rows_a0E" in n or "6rows_b0E" in n):
                suffix = "a" if "6rows_a0E" in n else "b"
                if size == 793 and "24bridge_producer_consumer6helper" in n:
                    key = suffix
                if size in (484, 481, 448, 576):
                    key = {484:"cold_",481:"cross_",448:"cold_job_",576:"cross_job_"}[size]+suffix
            if group == "collects":
                if "8holdings0E" in n:
                    key = {978:"c",484:"cold_c",481:"cross_c",448:"cold_job_c",576:"cross_job_c"}.get(size)
                if size in (903,997) and "24bridge_producer_consumer6helper" in n:
                    key = "due" if size == 903 else "fills"
                if "LinkedList" in n and size == 145 and "13push_back_mut" in n:
                    key = "push_fills" if "4Fill" in n else "push_c"
                if "LinkedList" in n and size == 241 and "4Drop4drop" in n:
                    key = "drop_c"
                if "linked_list4Node" in n and size in (128,131) and "drop_in_place" in n:
                    key = "node_c" if "TjyE" in n else "node_fills"
            if group == "lists":
                if size in (243,250) and "ListVecFolder" in n and "8complete" in n:
                    key = "list" if size == 243 else "complete_ab"
                if size in (160,227) and "LinkedList" in n and "4drop" in n:
                    key = "drop_list" if size == 160 else "drop_ab"
            if group == "joins" and size in (578,1521) and ("6rows_a0E" in n or "6rows_b0E" in n):
                key = ("join_" if size == 1521 else "job_")+("a" if "6rows_a0E" in n else "b")
            if group == "joins48" and size in (578,1790,1806) and ("8holdings0E" in n or "5fills0E" in n):
                key = ("job_" if size == 578 else "join_")+("c" if "8holdings0E" in n else "fills")
            if group == "folds" and size == 790 and ("6rows_a0E" in n or "6rows_b0E" in n):
                key = "fold_a" if "6rows_a0E" in n else "fold_b"
            if group == "fold48" and size == 552 and "8holdings0E" in n and "consume_iter" in n:
                key = "fold_c"
            if key:
                require(key not in sections, "duplicate "+key)
                row = get(elf,s)
                row["symbol"] = clean(row["symbol"])
                row["fields"] = [[off,clean(n),kind,a] for off,n,kind,a in row["fields"]]
                sections[key] = dict(group=group, **row)
    validate(sections)
    return dict(sorted(sections.items()))


def validate(items):
    def ref(key, offset):
        return one(n for o,n,k,a in items[key]["fields"] if o == offset).removeprefix(".text.").removeprefix("unlikely.")

    def same(key, offset, name):
        require(ref(key,offset) == items[name]["symbol"], f"broken compiler edge {key}+{offset} to {name}")

    def clause(key, offset, name):
        require(name in ref(key,offset), f"missing compiler role {key}+{offset} {name}")

    for key in ("a","b","c"):
        user = key != "c"
        role = "6rows_"+key+"0E" if user else "8holdings0E"
        for prefix in ("","fold_","join_","job_","cold_","cold_job_","cross_","cross_job_"):
            require(role in items[prefix+key]["symbol"], "mixed source profile")
        same(key,551 if user else 614,"join_"+key)
        same(key,757 if user else 917,"cold_"+key)
        same(key,784 if user else 944,"cross_"+key)
        same("cold_"+key,146,"cold_job_"+key)
        same("cross_"+key,159,"cross_job_"+key)
        same("cold_job_"+key,149,"join_"+key)
        same("cross_job_"+key,147,"join_"+key)
        same("join_"+key,274,"job_"+key)
        same("job_"+key,101,key)
        same("join_"+key,466,key)
        same("join_"+key,983 if user else 969,key)
        if user:
            same(key,190,"fold_"+key)
            clause(key,228,"8complete")
            clause(key,692,"LinkedList")
        else:
            # The holding-specific companion profile names User in a separate crate.
            clause(key,175,"3VecTjy")
            require("3VecTjy" in items["fold_c"]["symbol"],"wrong companion row type")
        for offset,symbol in ((255 if user else 279, "FnOnce9call_once"),
                              (291 if user else 366,"global_registry"),
                              (487 if user else 550,"WORKER_THREAD_STATE"),
                              (502 if user else 565,"global_registry"),
                              (735 if user else 895,"9panic_fmt")):
            clause(key,offset,symbol)
    for key in ("fills","c"):
        same(key,236,"push_"+key)
        same("push_"+key,133,"node_"+key)
    same("c",960,"drop_c")
    same("list",225,"drop_list")
    same("complete_ab",226,"drop_ab")
    for name,off in (("list",53),("complete_ab",66),("push_c",39),("push_fills",39)):
        clause(name,off,"_rjem_malloc")
    for name,off in (("list",158),("c",355),("fills",355),("due",355)):
        clause(name,off,"_rjem_sdallocx")
    require(len(items)==37, "unexpected section count "+str(len(items)))


if __name__ == "__main__":
    json.dump(select(Path(sys.argv[1])),sys.stdout,indent=2, sort_keys=True)
    print()

