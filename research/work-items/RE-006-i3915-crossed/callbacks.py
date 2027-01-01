"""RE-006 #3915. Rust IndexMap slot-validation callbacks."""
import io
import json
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

from verify import HERE, REL, SHA, check, compare, record, reject, sha, word

CASES = (
    (0x5943160, 0x58e8970, 0x5b5bc90),
    (0x5943850, 0x58e74c0, 0x5b5bde0),
)
INDEX = "indexmap::map::IndexMap<K,V,S>::get_index_of"
USER = "lookup::search_owner::search_owner"
TRIGGER = "lookup::search_trigger::search_trigger"
PANIC = "core::panicking::panic_bounds_check"
HELPERS = {INDEX: 0x4ef4010, USER: 0x57f7bd0, TRIGGER: 0x57fbf50}
BINDINGS = {
    INDEX: (4,0x4ef4010,"e8"), USER: (4,0x57f7bd0,"e8"), TRIGGER: (4,0x57fbf50,"e8"),
    "memcmp": (9,0x64dfb50,"ff15"), "Location": (2,0x649e918,"488d05"),
    PANIC: (9,0x64df620,"ff15"),
}
OFFSETS = (0x92,0x135,0x19d,0x269,0x2a2,0x2bc,0x2c8,0x355,0x3bd,0x489,0x4fe,0x585,0x606,0x6d4)
ORDER = (INDEX,"memcmp",USER,TRIGGER,INDEX,"Location",PANIC,"memcmp",USER,TRIGGER,
         INDEX,"memcmp",USER,TRIGGER)
PATH = "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs"


def demangle(name):
    return subprocess.check_output(["c++filt","-s","rust","-i",name],text=True).strip()


def extract(folder):
    functions = {}
    for glob in ("prod.prod.*.o","prod.lookup*.o"):
        for path in sorted(folder.glob(glob)):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            table = obj.get_section_by_name(".symtab")
            for sym in table.iter_symbols():
                ix = sym["st_shndx"]
                if sym["st_info"]["type"]!="STT_FUNC" or not isinstance(ix,int):
                    continue
                name = demangle(sym.name)
                if name=="check" or name in HELPERS:
                    section = obj.get_section(ix)
                    check(sym["st_value"]==0 and sym["st_size"]==section["sh_size"],"function size")
                    check(name not in functions,"duplicate symbol")
                    functions[name] = (obj,ix,section.data())
    obj,ix,body = functions.pop("check")
    check(obj.get_section(ix).name==".text.check","callback section")
    helpers = {name:functions[name][2].hex() for name in HELPERS}
    syms = obj.get_section_by_name(".symtab")
    fields = []
    for rel in obj.get_section_by_name(".rela.text.check").iter_relocations():
        sym = syms.get_symbol(rel["r_info_sym"])
        check(sym["st_value"]==0,"symbol offset")
        symbol = sym.name or obj.get_section(sym["st_shndx"]).name
        if symbol.startswith(".data.rel.ro."):
            location = obj.get_section(sym["st_shndx"]).data()
            ref, = obj.get_section_by_name(".rela"+symbol).iter_relocations()
            check(ref["r_offset"]==0 and ref["r_info_type"]==1,"Location path relocation")
            path_symbol = syms.get_symbol(ref["r_info_sym"])
            data = obj.get_section(path_symbol["st_shndx"]).data()
            p = path_symbol["st_value"]+ref["r_addend"]
            literal = data[p:p+word(location,8)].decode()
            symbol = "Location"
        fields.append(dict(offset=rel["r_offset"],kind=rel["r_info_type"],addend=rel["r_addend"],
                           symbol=demangle(symbol.removeprefix(".text."))))
    tables = obj.get_section_by_name(".eh_frame").data()
    ref, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
            if syms.get_symbol(r["r_info_sym"])["st_shndx"]==ix]
    check(ref["r_info_type"]==2 and ref["r_addend"]==0,"frame relocation")
    pos = ref["r_offset"]-8
    fde = record(tables,pos)
    cie = record(tables,pos+4-word(fde,4))
    check(not word(fde,8) and word(fde,12)==len(body),"object FDE")
    return dict(body=body.hex(),fields=fields,cie=cie.hex(),fde=fde.hex(),
                helpers=helpers,location=location.hex(),path=literal)


def bind(node, start, source):
    body = bytearray.fromhex(source["body"])
    check(len(body)==1772,"extent")
    loc = bytes.fromhex(source["location"])
    check(source["path"]==PATH and loc==struct.pack("<QQII",0,len(PATH),762,26) and
          loc==node.read(0x649e918,24,".data.rel.ro") and
          node.pointers[0x649e918]==0x449ca9 and
          node.read(0x449ca9,len(PATH),".rodata")==PATH.encode(),"Location")
    for field,off,name in zip(source["fields"],OFFSETS,ORDER,strict=True):
        kind,dest,opcode = BINDINGS[name]
        check(field==dict(offset=off,kind=kind,addend=-4,symbol=name) and word(body,off)==0,"RELA")
        op = bytes.fromhex(opcode)
        check(body[off-len(op):off]==op,"object opcode")
        node.edge(start+off-len(op),opcode,dest)
        struct.pack_into("<i",body,off,dest+field["addend"]-(start+off))
    return bytes(body)


def frame(node,start,source):
    row = node.fdes[start]
    c,f = row["cie"],row["fde"]
    cie, fde = [bytearray.fromhex(source[k]) for k in ("cie","fde")]
    check(not row["lsda"] and row["end"]==start+1772,"target extent")
    check(len(cie)==24 and node.read(c,24,".eh_frame")==cie,"CIE")
    check(word(fde,4)>0 and not word(fde,8),"unplaced FDE")
    struct.pack_into("<Ii",fde,4,f+4-c,start-(f+8))
    check(len(fde)==76 and node.read(f,76,".eh_frame")==fde,"FDE")
    return dict(cie=c,fde=f,lsda=None)


def replay(node,windows,objects):
    raw = bytes.fromhex(objects["body"])
    refs = [BINDINGS[name][1] for name in ORDER]
    check(node.pointers[0x64df620]==0x1680cbf and 0x1680cbf in node.fdes,"bounds panic")
    dyn = node.elf.get_section_by_name(".rela.dyn")
    st = node.elf.get_section(dyn["sh_link"])
    symbols = {off:info>>32 for off,info,add in struct.iter_unpack("<QQq",dyn.data())
               if (info & 0xffffffff)==6 and add==0}
    check(st.get_symbol(symbols[0x64dfb50]).name=="memcmp","GLOB_DAT memcmp")
    print("slot callback",PATH,762,26)
    print("relocations",[(hex(off),hex(dest)) for off,dest in zip(OFFSETS,refs,strict=True)])
    records, blob, helpers = [], bytearray(), {}
    for symbol,dest in HELPERS.items():
        compiled = bytes.fromhex(objects["helpers"][symbol])
        size = node.fdes[dest]["end"]-dest
        target = node.read(dest,size)
        equal = sum(a==b for a,b in zip(target,compiled))
        print(symbol,hex(dest),"compiled",len(compiled),"target",size,"raw equal",equal)
        helpers[symbol] = dict(target=dest,size=size,sha256=sha(target),raw_equal=equal)
    for start,parent,driver in CASES:
        node.edge(parent+0x89,"e8",driver)
        node.edge(driver+0x12a,"e8",start)
        target = node.read(start,1772)
        placed = bind(node,start,objects)
        compare(placed,target)
        cfi = frame(node,start,objects)
        dis = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
        instructions = list(dis.disasm(placed,start))
        check(len(instructions)==405 and instructions[-1].mnemonic=="ret" and
              instructions[-1].address+1==start+1772,"decoded body")
        diff = [i for i,(a,b) in enumerate(zip(raw,target,strict=True)) if a!=b]
        print(f"{parent:#x} -> {driver:#x} -> {start:#x}..{start+1772:#x}",
              f"raw {1772-len(diff)}/1772, placed 1772/1772, masks 0")
        print("raw differences",diff)
        print("CIE",hex(cfi["cie"]),"FDE",hex(cfi["fde"]),"no LSDA")
        for i in range(1772):
            bad = bytearray(placed)
            bad[i] ^= 1
            reject("text",lambda:compare(bad,target))
        reject("extent",lambda:compare(placed[:-1],target))
        for i,field in enumerate(objects["fields"]):
            fields = objects["fields"].copy()
            fields[i] = dict(field,symbol=field["symbol"]+"_other")
            reject("RELA",lambda:bind(node,start,dict(objects,fields=fields)))
        reject("Location",lambda:bind(node,start,dict(objects,path=PATH+"!")))
        for k in ("cie","fde"):
            bad = bytearray.fromhex(objects[k])
            bad[-1] ^= 1
            reject(k.upper(),lambda:frame(node,start,dict(objects,**{k:bad.hex()})))
        print("rejected 1772 text mutations, short extent, 14 wrong symbols, Location, CIE and FDE")
        records.append(dict(start=start,parent=parent,driver=driver,raw_sha256=sha(raw),
                            target_sha256=sha(target),placed_sha256=sha(placed),differences=diff,
                            unwind=cfi,destinations=refs))
        windows.append(dict(id=f"node115-re006-crossed-slot-{start:x}",target="node115",
            component="orderbook",label=f"Crossed-book slot link validation ({start:#x})",
            source_kind="Independent Rust 1.95.0 ThinLTO and IndexMap 2.10.0 with target-derived placement",
            boundary_basis="Complete #115 FDE, dispatch call, Rust symbol and CFI",
            start=start,end=start+1772,target_body_sha256=sha(target),
            evidence=REL+"/callbacks.json",source=dict(path=REL+"/callbacks.bin",encoding="binary",
            offset=len(blob),length=1772,body_sha256=sha(placed)),relocations=None))
        blob.extend(placed)
    report = dict(node=SHA,object=objects,records=records,helpers=helpers)
    return [(HERE/"callbacks.json",(json.dumps(report,indent=2, sort_keys=True)+"\n").encode()),
            (HERE/"callbacks.bin",bytes(blob))]
