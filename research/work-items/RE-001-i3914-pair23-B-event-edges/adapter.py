"""Typed cleanup and exception records from the existing RE-001 #3914 Uint adapter."""
import copy
import io
import re
import struct

from elftools.elf.elffile import ELFFile
from verify import UINT, WI, check, digest, rel, u32

TOKEN = 0x3d8fae0
VECTOR = 0x44e3500
TABLE = 0x7bdfb4
PROBE = WI / "RE-001-i3914-l1-shared-rebuild-uint-triple"
# Static reference layout for comparison. The GOT/PLT destinations are observed,
# not predictions about an independently linked image.
BINDINGS = {
    "uint_triple": UINT,
    ".text._ZN4core3ptr37drop_in_place$LT$candidate..Token$GT$17hHASH": TOKEN,
    ".text._ZN4core3ptr60drop_in_place$LT$alloc..vec..Vec$LT$candidate..Token$GT$$GT$17hHASH": VECTOR,
    ".rodata._ZN4core3ptr37drop_in_place$LT$candidate..Token$GT$17hHASH": TABLE,
    "_rjem_malloc": 0x64df480,
    "_rjem_sdallocx": 0x64df4a0,
    "_Unwind_Resume": 0x63f0a50,
    "_ZN9candidate6encode17hHASH": 0x64e0140,
    "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": 0x64df4c0,
    "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error": 0x64df490,
}


def normalized(sym):
    return re.sub(r"17h[0-9a-f]{16}E$", "17hHASH", sym)


def relocations(elf, section):
    relocs = elf.get_section_by_name(".rela" + section)
    syms = elf.get_section(relocs["sh_link"])
    for r in relocs.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or elf.get_section(s["st_shndx"]).name
        yield (r["r_offset"],r["r_info_type"],r["r_addend"],name)


def unwind(raw, fp):
    cp = fp+4-u32(raw,fp+4)
    cie = raw[cp:cp+4+u32(raw,cp)]
    fde = raw[fp:fp+4+u32(raw,fp)]
    check(cie[9:14]==b"zPLR\0" and fde[16]==4, "unwind encoding")
    return cp, cie, fde


def extract(path):
    obj = path.read_bytes()
    elf = ELFFile(io.BytesIO(obj))
    check(elf["e_machine"]=="EM_X86_64" and elf["e_type"]=="ET_REL", "ELF type")
    eh = elf.get_section_by_name(".eh_frame").data()
    pointers = {offset:(kind,addend,sym) for offset,kind,addend,sym in relocations(elf,".eh_frame")}
    records = {}
    for section in elf.iter_sections():
        name = section.name
        if name != ".text.uint_triple" and not (
                name.startswith(".text.") and "drop_in_place" in name and "candidate..Token" in name):
            continue
        addr = UINT if name == ".text.uint_triple" else BINDINGS[normalized(name)]
        start, = [o for o,r in pointers.items() if r == (2,0,name)]
        cp, cie, fde = unwind(eh,start-8)
        lsda = ".gcc_except_table." + name[6:]
        check(pointers[start+9] == (2,0,lsda), "exception relocation")
        check(pointers[cp+19] == (2,0,"DW.ref.rust_eh_personality"), "personality relocation")
        records[hex(addr)] = dict(name=name,text=section.data().hex(),
             relocations=[list(r) for r in relocations(elf,name)],cie=cie.hex(),fde=fde.hex(),
             lsda=elf.get_section_by_name(lsda).data().hex())
        if addr == TOKEN:
            table = ".rodata." + name[6:]
            records[hex(addr)]["table"] = elf.get_section_by_name(table).data().hex()
            records[hex(addr)]["table_relocations"] = [list(r) for r in relocations(elf,table)]
    check(len(records)==3,"adapter and two cleanups")
    return dict(object_sha256=digest(obj),records=records)


def placed_table(raw, relocs):
    check(raw == bytes(36) and len(relocs) == 9,"jump table extent")
    linked = bytearray(raw)
    for j, (offset,kind,addend,symbol) in enumerate(relocs):
        check(kind==2 and offset==4*j and BINDINGS.get(normalized(symbol))==TOKEN,"table input")
        struct.pack_into("<i",linked,offset,TOKEN+addend-(TABLE+offset))
    return bytes(linked)


def compare(image, source):
    results = {}
    for start in (UINT, TOKEN, VECTOR):
        rec = source["records"][hex(start)]
        end,fp = image.frames[start]
        target = image.code(start,end)
        orig = bytes.fromhex(rec["text"])
        check(len(orig)==len(target), "complete extent")
        placed = bytearray(orig)
        edges = {}
        for va,n,op,args in image.decode(start):
            if (op == "call" and args != hex(start)) or "rip" in args:
                edges[va+n-start-4] = op
        check(set(edges)=={r[0] for r in rec["relocations"]}, "operand coverage")
        check(len(edges)==len(rec["relocations"]), "duplicate operand")
        for offset,kind,addend,sym in rec["relocations"]:
            destination = BINDINGS[normalized(sym)]
            check(orig[offset:offset+4]==bytes(4) and addend==-4,"RELA placeholder")
            if kind == 2:
                check(destination==TABLE and edges[offset]=="lea", "jump table operand")
            elif kind == 4:
                check(destination in (TOKEN,VECTOR,0x63f0a50) and orig[offset-1]==0xe8, "PLT32")
            else:
                check(kind == 9 and orig[offset-2:offset] in (b"\xff\x15",b"\xff\x25"),"GOTPCREL")
            struct.pack_into("<i", placed, offset, destination+addend-(start+offset))
        check(placed == target, "placed text")
        cp, cie, fde = unwind(image.m,fp)
        lp = rel(image.m,fp+17)
        table = bytes.fromhex(rec["lsda"])
        check(table[:2] == b"\xff\x9b" and len(table)==(3+table[2]+1+3)//4*4, "exception extent")
        check(table == image.m[lp:lp+len(table)], "exception bytes")
        sc, sf = bytearray.fromhex(rec["cie"]), bytearray.fromhex(rec["fde"])
        check(sc[19:23]==bytes(4) and sf[8:12]==sf[17:21]==bytes(4), "CFI placeholders")
        struct.pack_into("<i",sc,19,0x64efa28-(cp+19))
        struct.pack_into("<I",sf,4,fp+4-cp)
        struct.pack_into("<i",sf,8,start-(fp+8))
        struct.pack_into("<i",sf,17,lp-(fp+17))
        check(sc==cie and sf==fde,"placed CIE/FDE")
        row = dict(size=len(orig),target_sha256=digest(target),compiler_sha256=digest(orig),
                   equal_before_placement=sum(x==y for x,y in zip(orig,target)),
                   relocations=len(edges),non_relocation_bytes=len(orig)-len(edges)*4,
                   placed_equal=placed==target,cie=hex(cp),fde=hex(fp),fde_size=len(fde),
                   exception=hex(lp),exception_size=len(table))
        if start == TOKEN:
            linked = placed_table(bytes.fromhex(rec["table"]),rec["table_relocations"])
            check(linked==image.m[TABLE:TABLE+36],"placed jump table")
            targets = [TABLE+val for val in struct.unpack("<9i", linked)]
            check(set(targets)<={op[0] for op in image.decode(start)},"jump table boundary")
            row.update(table=hex(TABLE),table_bytes=linked.hex(),table_destinations=list(map(hex,targets)))
        results[hex(start)] = row
    return results


def controls(image, source):
    results = {}
    for field, va, area, index in [
        ("text",UINT,"text",0), ("jump",TOKEN,"table",0),
        ("LSDA",VECTOR,"lsda",8), ("CFI",TOKEN,"fde",31),
        ("personality",VECTOR,"cie",11),("extent",TOKEN,"text",-1),
    ]:
        altered = copy.deepcopy(source)
        row = altered["records"][hex(va)]
        data = bytearray.fromhex(row[area])
        if index == -1:
            data.pop()
        else:
            data[index] ^= 1
        row[area] = data.hex()
        try:
            compare(image,altered)
        except ValueError as exc:
            results[field] = str(exc)
        else:
            raise ValueError("accepted mutant " + field)
    for field in ("callee","table_target"):
        altered = copy.deepcopy(source)
        if field=="callee":
            altered["records"][hex(UINT)]["relocations"][0][3] = "_rjem_sdallocx"
        else:
            altered["records"][hex(TOKEN)]["table_relocations"][1][2] += 4
        try:
            compare(image,altered)
        except ValueError as exc:
            results[field] = str(exc)
        else:
            raise ValueError("accepted " + field)
    return results
