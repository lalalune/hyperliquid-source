"""Static comparison of retained deficit consumers and CFI. MIT."""
import json
import struct
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

base = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(base.parent/"RE-007-node115-margin-folds/fold-unwind"))
from check import Image, compare, decode, require, v

pair = json.loads((base/"single-build/result.json").read_text(encoding="utf-8"))


def checked(raw, target, fields):
    row = compare(raw, target, fields)
    for i, (off, old, new) in enumerate(fields):
        bad = fields.copy()
        bad[i] = off, old, new+1
        try:
            compare(raw, target, bad)
        except ValueError:
            continue
        raise ValueError("accepted redirected binding")
    return dict(row, rejected_shifts=len(fields))


def symbols(path):
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        sym = elf.get_section_by_name(".symtab")
        names = {s.name:s["st_value"] for s in sym.iter_symbols() if s["st_value"]}
        imports = {}
        for name in (".rela.dyn", ".rela.plt"):
            rel = elf.get_section_by_name(name)
            table = elf.get_section(rel["sh_link"])
            for r in rel.iter_relocations():
                imports[r["r_offset"]] = (r["r_info_type"],table.get_symbol(r["r_info_sym"]).name)
        return names, imports


def frame(im, start):
    f = im.frames[start]
    require(f["start"] == start and f["lsda"], "frame")
    p = f["fde"]
    return f, [p+4-f["cie"], start-p-8, f["lsda"]-p-17]


def run(path):
    src, dst = Image(path), Image(v.ROOT/v.NODE)
    require(v.digest(dst.img) == pair["target"] == v.SHA, "node")
    names, imports = symbols(path)
    rows = {}
    for n, item in pair["units32"].items():
        ref = pair["comparison"][n]
        a, b = names[item["symbol"]], int(ref["start"],16)
        f,x = frame(src,a)
        g,y = frame(dst,b)
        size = f["end"]-a
        require(size == g["end"]-b == ref["after"], "extent")
        code = src.read(".text",a,size)
        target = dst.read(".text",b,size)
        require(target.hex() == ref["target"], "body")
        calls = {i.address+i.size-4-a:i for i in decode(code,a).values() if i.mnemonic=="call"}
        fields, edges = [], []
        for r,(off,kind,key,dest) in zip(item["relocations"],ref["edges"],strict=True):
            i = calls.pop(off)
            require(i.bytes[:-4] == (b"\xe8" if kind==4 else b"\xff\x15"), "call kind")
            old = struct.unpack_from("<i",code,off)[0]
            addr = a+off+4+old
            symbol = r["symbol"]
            if key == "memcpy":
                require(imports[addr] == (6,key), "copy slot")
            elif key == "_rjem_sdallocx":
                require(src.dynamic[addr] == names[key], "deallocator")
            elif key == "_Unwind_Resume":
                stub = src.read(".plt",addr,6)
                require(stub[:2] == b"\xff\x25" and
                        imports[addr+6+struct.unpack_from("<i",stub,2)[0]] == (7,key), "resume")
            else:
                require(names[symbol] == addr, "direct callee")
            fields.append((off,old,dest-b-off-4))
            edges.append([hex(i.address),symbol,hex(addr),hex(dest)])
        require(not calls, "extra call")
        table = src.table(f["lsda"])
        require(table == dst.table(g["lsda"]), "LSDA")
        rows[n] = dict(source=f,target=g,edges=edges,code=checked(code,target,fields),
                       lsda=table.hex(),fde=checked(src.entry(f["fde"]),dst.entry(g["fde"]),
                       list(zip((4,8,17),x,y))))
    require(all(r["source"]["cie"] == f["cie"] and r["target"]["cie"] == g["cie"]
                for r in rows.values()), "shared CIE")
    u,w = src.personality(f["cie"]),dst.personality(g["cie"])
    require(u[1] == names["rust_eh_personality"] and u[2] == w[2] == 1439, "personality")
    cie = checked(src.entry(f["cie"]),dst.entry(g["cie"]),
                  [(19,u[0]-f["cie"]-19,w[0]-g["cie"]-19)])
    return dict(target=v.SHA,elf=v.digest(src.img),rows=rows,cie=cie,personality=[u,w])


if __name__ == "__main__":
    a,b = map(Path,sys.argv[1:])
    require(not a.samefile(b) and a.read_bytes()==b.read_bytes(), "two links")
    print(json.dumps(run(a),indent=2,sort_keys=True))
