"""Read complete post-ThinLTO sections and compiler-side symbols without node data."""
from hashlib import sha256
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
        for mode in ("early", "rotate", "late", "extra"):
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
        require((kind in (2, 4, 9) and addend == -4) and exported[off:off+4] == bytes(4), "nonzero RELA")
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


def clean(s):
    s = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.[0-9]+)?$", "", s)
    s = re.sub(r"\.llvm\.[0-9]+$", "", s)
    return re.sub(r"anon\.[0-9a-f]{32}\.", "anon.", s)




def capture(archive):
    defs, duplicate, origins = {}, set(), {}
    for path, buf in data(archive):
        mode, _ = path.split("/")
        elf = ELFFile(BytesIO(buf))
        require(elf["e_type"]=="ET_REL" and elf["e_machine"]=="EM_X86_64","compiler object")
        origins[elf] = (path, sha256(buf).hexdigest())
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(sym["st_shndx"],int) or not sym.name:
                continue
            key = mode,sym.name
            if key in defs:
                duplicate.add(key)
            else:
                defs[key] = elf,sym

    def choose(mode,tag,n):
        return [name for (m,name),(e,s) in defs.items()
                if m==mode and s["st_info"]["type"]=="STT_FUNC" and s["st_size"]==n and tag in name]

    rec, provenance = {}, {}
    def keep(key,mode,symbol):
        require((mode,symbol) not in duplicate, "ambiguous definition "+key)
        elf,s = defs[mode,symbol]
        obj = get(elf,s)
        print(key,len(obj["body"])//2,*origins[elf],s.name)
        rec[key] = obj
        provenance[key] = (elf,s)
        return obj

    def refer(parent,at,role,mode="late"):
        name = one(x[1] for x in rec[parent]["fields"] if x[0]==at).removeprefix(".text.")
        if role in rec:
            require(rec[role]["symbol"]==name, "caller symbol disagreement "+role)
        else:
            keep(role,mode,name)

    for role,tag in (("dirs","2fu11directories"),("files","2fu15non_directories")):
        keep(role+"_entry","late",one(choose("late",tag,203)))
        refer(role+"_entry",71,"pairs")
        refer(role+"_entry",169,role+"_set")
        refer(role+"_set",67,role)
        refer(role+"_set",262,"outer_drop")
        for offset in (55,164,199,407,615):
            refer(role,offset,"drain")
        for offset in (774,814):
            refer(role,offset,"discard")
        refer(role,530,"amortize")
        refer(role,795,"inner_drop")
        for earlier,n in (("early",800),("rotate",832)):
            before = keep(role+"_"+earlier,earlier,rec[role]["symbol"])
            require(len(before["body"])==2*n,"earlier stage extent")
        require(rec[role+"_rotate"]==rec[role],"late pass changed parent")
    refer("pairs",40,"pair_vec")
    refer("pair_vec",550,"amortize")
    refer("amortize",96,"pairs_finish")
    for i in (21,71):
        refer("discard",i,"drain")
    for key in ("inner_drop","drain"):
        keep(key+"_rotate","rotate",rec[key]["symbol"])
    require([len(rec[k]["body"])//2 for k in ("inner_drop_rotate","inner_drop","drain_rotate","drain")]
            == [120,124,917,958], "cleanup transformation")
    keep("nested","late",one(choose("late","SpecFromIterNested",832)))
    require(rec["nested"]["body"]==rec["files"]["body"] and rec["nested"]["symbol"]!=rec["files"]["symbol"]
            and rec["inner_drop"]["body"]==rec["outer_drop"]["body"]
            and rec["inner_drop"]["symbol"]!=rec["outer_drop"]["symbol"],"alias control")
    require([i for i,(x,y) in enumerate(zip(bytes.fromhex(rec["dirs"]["body"]),bytes.fromhex(rec["files"]["body"])))
             if x!=y]==[104,105,464,465],"directory predicate opcodes")

    keep("drop","extra",one(choose("extra","drop_in_place$LT$alloc..vec..Vec",128)))
    keep("marker","extra",one(choose("extra","Debug$GT$3fmt",1478)))
    layouts = []
    for symbol in sorted(choose("extra","8grow_one",100)):
        elf,s = defs["extra",symbol]
        buf = elf.get_section(s["st_shndx"]).data()
        require(buf[38:40]==b"\x41\xb8" and buf[44:46]==b"\x41\xb9","layout loads")
        layout = [word(buf,40),word(buf,46)]
        layouts.append([*layout,sha256(buf).hexdigest()])
        if layout == [8,1000]:
            require("grow" not in rec,"ambiguous grow")
            keep("grow","extra",symbol)
    require(len(layouts)==6 and "grow" in rec,"growth specializations")
    rec["grow"]["layouts"] = sorted(layouts)
    refer("grow",54,"grow_finish","extra")
    refer("grow",96,"handle","extra")
    require(rec["grow_finish"]["body"]==rec["pairs_finish"]["body"] and
            rec["grow_finish"]["fields"]==rec["pairs_finish"]["fields"],"allocator family")
    for i,k in ((192,"signed"),(1402,"signed"),(665,"unsigned"),(763,"unsigned")):
        refer("marker",i,k,"extra")
    elf,a = provenance["signed"]
    other,b = provenance["unsigned"]
    require(elf is other and a["st_shndx"]<b["st_shndx"] and not any(
            elf.get_section(i)["sh_flags"]&4 for i in range(a["st_shndx"]+1,b["st_shndx"])),
            "integer callbacks not consecutive")
    rec["marker"]["callback_order"] = [a["st_shndx"],b["st_shndx"]]

    e,func = provenance["marker"]
    sec = e.get_section(func["st_shndx"])
    rels = e.get_section_by_name(".rela"+sec.name)
    syms = e.get_section(rels["sh_link"])
    literals = {}
    for rel in rels.iter_relocations():
        if rel["r_info_type"]!=2:
            continue
        i = rel["r_offset"]
        t = syms.get_symbol(rel["r_info_sym"])
        obj = e
        if not isinstance(t["st_shndx"],int):
            require(("extra",t.name) not in duplicate, "ambiguous constant")
            obj,t = defs["extra",t.name]
        c = obj.get_section(t["st_shndx"])
        raw = c.data()
        start = t["st_value"]
        content = raw[start:start+(t["st_size"] or len(raw))]
        if i==25:
            cells = refs(obj,c.name)
            require(len(cells)==225 and raw==bytes(900) and c["sh_addralign"]==4,"switch")
            arms = []
            for j,(pos,name,typ,addend) in enumerate(cells):
                require((pos,name,typ)==(j*4,sec.name,2) and 0<=addend-pos<func["st_size"], "switch arm")
                arms.append(addend-pos)
            rec["marker"]["arms"] = arms
        elif i in (743,1382):
            members = refs(obj,c.name)
            require(content==struct.pack("<6Q",0,24,8,0,0,0) and len(members)==3,"PadAdapter table")
            for idx,(pos,name,typ,addend) in enumerate(members):
                require((pos,typ,addend)==(24+idx*8,1,0),"PadAdapter member")
                role = ["put_str","put_char","put_fmt"][idx]
                if i==743:
                    keep(role,"extra",name)
                else:
                    require(rec[role]["symbol"]==name,"different PadAdapter")
            rec["marker"]["adapter"] = content.hex()
        else:
            require(not refs(obj,c.name) and c["sh_flags"] in (2,18) and c["sh_addralign"]==1,"literal")
            merge = c["sh_entsize"] if c["sh_flags"]==18 else 0
            require(merge in (0,len(content)) and content,"mergeable constant")
            literals[i] = [content.decode(),merge,t["st_shndx"],start]
    rec["marker"]["literals"] = literals
    for r in rec.values():
        r["symbol"] = clean(r["symbol"])
        r["fields"] = [[o,clean(n),k,a] for o,n,k,a in r["fields"]]
    return rec


if __name__=="__main__":
    output = capture(Path(sys.argv[1]))
    Path(sys.argv[2]).write_text(json.dumps(output,indent=2, sort_keys=True)+"\n")

