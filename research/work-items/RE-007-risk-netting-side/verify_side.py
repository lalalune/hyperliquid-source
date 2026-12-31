"""Unlinked netting check. Field associations, no masking across unequal extents."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "research/work-items/RE-007-risk-margin-bin")
from check import elf, frame, need, uw

P = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
A = 0x469b990
BUILD = ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes",
         "--crate-type=lib", "--emit=obj", str(P/"side.rs")]
# Target instruction offset, operand destination, source symbol fragment, by object field.
SITES = [
    (70,0x4716be0,"lookup"), (75,0x64fdaf8,"EMPTY"), (92,0x64fda80,"EMPTY"),
    (129,0x64e6d20,"cross"), (213,0x64e7b48,"position"), (290,0x448bc30,"update"),
    (473,0x64fda80,"EMPTY"), (501,0x64fdaf8,"EMPTY"), (508,0x648c498,".data.rel.ro"),
    (515,0x648c4c0,".data.rel.ro"), (535,0x64df9f0,"Once4call"),
    (574,0x64935f8,".data.rel.ro"), (587,0x64e4ea8,"report"),
    (649,0x46ec470,"discard"), (598,0x648be00,".data.rel.ro"), (605,0x64df830,"option13unwrap"),
    (679,0x648ba50,".data.rel.ro"), (695,0x64e4ea8,"report"),
    (709,0x7db94c,".rodata"), (716,0x6493768,".data.rel.ro"),
    (723,0x6493638,".data.rel.ro"), (740,0x64df6a0,"result13unwrap"),
    (746,0x7c95fa,".rodata"), (753,0x6484120,".data.rel.ro"),
    (760,0x6482758,".data.rel.ro"), (777,0x64df6a0,"result13unwrap")]
SLOTS = {0x64e6d20:0x3beb980, 0x64e7b48:0x42051d0, 0x64df9f0:0x5c87d50,
         0x64e4ea8:0x4524e40, 0x64df830:0x1680c10, 0x64df6a0:0x1680c30,
         0x64fda80:0x44e9f40, 0x648c4b0:0x44dd1b0, 0x648c4b8:0x44db370,
         0x6493780:0x4592980, 0x6484138:0x41d5100}


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        obj = Path(tmp)/"side.o"
        subprocess.run(BUILD+["-o",str(obj)],check=True)
        funcs = elf.functions(obj.read_bytes())
        name, = [n for n in funcs if "4side17h" in n]
        init, = [n for n in funcs if "12perp_default17h" in n]
        with obj.open("rb") as stream:
            e = ELFFile(stream)
            lazy = funcs[name][1][1]["symbol"]
            data = e.get_section_by_name(lazy).data()
            rs = e.get_section_by_name(".rela"+lazy)
            r, = rs.iter_relocations()
            symbol = e.get_section(rs["sh_link"]).get_symbol(r["r_info_sym"])
            need((r["r_offset"],r["r_info_type"],r["r_addend"])==(0,1,0)
                 and e.get_section(symbol["st_shndx"]).name == ".text."+init, "lazy initializer")
        return name, funcs[name], funcs[init], frame(obj,name), data


def decode(body):
    md = cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_64)
    md.detail = True
    ins = {i.address:i for i in md.disasm(body,0)}
    need(sum(i.size for i in ins.values()) == len(body),"decode")
    return ins


def fields(code,raw,rel):
    source, target = decode(code),decode(raw)
    need((len(source),len(target))==(175,181), "instruction counts")
    pairs = []
    by_end = {i.address+i.size-4:i for i in source.values()}
    for (pc,dest,marker),r in zip(SITES,rel,strict=True):
        x, y = by_end[r["offset"]],target[pc]
        need(x.mnemonic == y.mnemonic and marker in r["symbol"],"operand role")
        need(r["width"]==4 and x.bytes[-4:]==bytes(4),"RELA")
        need(r["kind"]==(9 if x.mnemonic=="call" else 2),"kind")
        need(r["addend"]==(116 if dest==0x64fdaf8 else -4),"addend")
        need(y.mnemonic=="call" or "rip" in y.op_str,"target operand")
        field = pc+y.size-4
        need(field+4+A+struct.unpack_from("<i",raw,field)[0]==dest,"target address")
        pairs.append(dict(r, target_instruction=pc, target_field=field, destination=dest,
                          source_hex=x.bytes.hex(), target_hex=y.bytes.hex()))
    need({i.address for i in target.values() if "rip" in i.op_str or i.mnemonic=="call"} ==
         {s[0] for s in SITES},"all target references")
    return pairs


def branches(code,raw):
    a,b = decode(code),decode(raw)
    source = [0xa9,0xbe,0x13d,0x148,0x16d,0x172,0x189,0x19a]
    target = [0xa5,0xba,0x137,0x142,0x1c1,0x15b,0x171,0x182]
    rows = []
    for ins,sites in [(a,source),(b,target)]:
        need(sorted(sites)==[o for o,i in ins.items() if i.mnemonic in ("jo","jno")],"overflow count")
        edges = []
        for site in sites:
            i = ins[site]
            fail = i.operands[0].imm if i.mnemonic=="jo" else ins[site+i.size].operands[0].imm
            need(fail in ins,"overflow target")
            edges.append([site,fail,ins[fail].mnemonic,ins[fail].op_str])
        rows.append(edges)
        for n,kind in [(1,"0xc4"),(2,"0xc4"),(3,"0xc3"),(5,"0xc3")]:
            need(edges[n][-1].endswith(kind),"drop code")
        need([i.mnemonic for i in ins.values() if i.op_str.endswith("-0x64")] == ["cmp","cmp"],"floor")
    return list(zip(*rows))


def main(write):
    t = elf.Target()
    need(t.fde_extent(A)==783 and t.fde_extent(0x4486790)==343,"FDE")
    raw = t.read(A,783)
    print("RE-007 #3916",elf.TARGET_SHA256,hex(A),cs.__version__)
    caller = decode(t.read(0x4486790,343))
    for va in [0x44868a8,0x44868b7]:
        i = caller[va-0x4486790]
        need(i.mnemonic=="call" and 0x4486790+i.operands[0].imm==A,"caller")
        print("caller",hex(va),i.bytes.hex())
    sec = t.secs[".rela.dyn"]
    slots = {o:v for o,k,v in struct.iter_unpack("<QQq",elf.rodata(t,sec["addr"],sec["size"])) if k==8}
    for k,v in SLOTS.items():
        need(slots[k]==v,"dynamic binding")
        print(hex(k),hex(v),t.fde_extent(v))
    for addr in [0x4716be0,0x448bc30,0x46ec470]:
        print("direct",hex(addr),t.fde_extent(addr))
    for loc,line in [(0x648be00,204),(0x64935f8,70),(0x648ba50,70),(0x6493638,847),
                     (0x6482758,848),(0x648c4c0,219)]:
        n,l,c = struct.unpack("<QII",elf.rodata(t,loc+8,16))
        path = elf.rodata(t,slots[loc],n).decode()
        need(l==line and (loc!=0x648be00 or (c==57 and path=="l1/src/clearinghouse/position.rs")),"Location")
        print("Location",hex(loc),path,l,c)
    need(elf.rodata(t,0x7c95fa,43)==elf.rodata(t,0x7db94c,43)==b"called `Result::unwrap()` on an `Err` value","panic")
    print("twice", *BUILD)
    first = build()
    need(first==build(),"rebuild")
    name,(body,rel),(init,refs),f,lazy = first
    need(lazy == elf.rodata(t,0x64fda80,128) == bytes(120)+struct.pack("<Q",3), "lazy data")
    print("lazy",hex(0x64fda80),"128 raw, ABS64 vs RELATIVE, state",lazy[120])
    need(not refs and init==t.read(0x44e9f40,t.fde_extent(0x44e9f40)),"initializer")
    need(len(body)==f["range"]==758,"symbol vs FDE")
    g = uw.load_target().frame(A)
    need(f["cie"]==g["cie"] and f["lsda"] is None and g["lsda"] is None,"unwind")
    print("initializer raw",len(init),elf.sha(init))
    print("CIE",f["cie"].hex(),"CFA",f["cfa"].hex(),g["cfa"].hex())
    print("object",len(body),body.hex())
    print("target",len(raw),raw.hex())
    pairs = fields(body,raw,rel)
    edges = branches(body,raw)
    for x,y in edges:
        print("overflow",x,y)
    for row in pairs:
        bad = bytearray(raw)
        bad[row["target_field"]] ^= 1
        try:
            fields(body,bytes(bad),rel)
        except ValueError:
            continue
        raise ValueError("missed changed field")
    print("26 operand mutations rejected")
    data = dict(target_sha256=elf.TARGET_SHA256,compiler=BUILD,source_sha256=elf.sha((P/"side.rs").read_bytes()),
                records=[dict(start=A,end=A+len(raw),source_length=len(body),symbol=name,
                              target_body_sha256=elf.sha(raw),source_body_sha256=elf.sha(body),
                              associations=pairs,overflow=edges,slots=SLOTS)])
    for n,v in [("records.json",(json.dumps(data,indent=2, sort_keys=True)+"\n").encode()),("bodies.bin",body)]:
        if write:
            (P/n).write_bytes(v)
        need((P/n).read_bytes()==v,"replay")
        print(n,elf.sha(v))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("--write",action="store_true")
    main(parser.parse_args().write)
