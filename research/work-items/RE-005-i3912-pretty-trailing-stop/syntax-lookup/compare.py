"""Follow the paired trailing-stop selector into its lookup and unwind paths."""
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"syntax-caller"))
from check import Image, SHA, ELFFile, section, decode, references, pc, digest, VA

LOOKUP = 0x5c81950
SLOTS = {63:0x64ec6c8,80:0x64df698,97:0x64df480,120:0x64df508,
         205:0x64ec6d0,223:0x64ec5b0,239:0x64df498,278:0x63f0a50,
         291:0x64ec5b0,299:0x64df4c0}
FUNCS = {97:0x6355830,205:0x5c844a0,223:0x5c847a0,239:0x141e264,
         291:0x5c847a0,299:0x1680cab}
IMPORTS = {63:"getenv",80:"strlen",120:"memcpy",278:"_Unwind_Resume"}


def metadata(im, va):
    f = im.frames[va]
    c, r, t = (im.read(f[key],n) for key,n in (("cie",32),("fde",48),("lsda",32)))
    assert c[:4].hex()=="1c000000" and c[18]==155 and r[:4].hex()=="2c000000"
    assert r[16]==4 and pc(r,f["fde"],17)-4==f["lsda"]
    assert t.hex()=="ff9b1d011600e5010000e5010ef50100f3012700009a020da902017f00000000"
    print(f,c.hex(),r.hex(),t.hex())
    return c[:19]+c[23:],r[:4]+r[12:17]+r[21:],t


def dynamic(im):
    imports = {}
    for key,kind in [(".rela.dyn",6),(".rela.plt",7)]:
        rel = im.elf.get_section_by_name(key)
        table = im.elf.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            if r["r_info_type"]==kind and r["r_addend"]==0:
                imports[kind,r["r_offset"]] = table.get_symbol(r["r_info_sym"]).name
    return imports


def check(im, caller, va, obj, syms=None, bindings=None):
    code = im.body(caller)
    assert code[89:97].hex()=="488d9550feffffe8" and pc(code,caller,97)==va
    b = im.body(va)
    raw, rows = obj
    assert len(raw)==len(b)==303
    assert references(decode(raw))==[k for k,*_ in rows]==sorted([19,41,54,167,199,217,257,285,*SLOTS])
    placed = bytearray(raw)
    imports = dynamic(im) if bindings is None else bindings
    for k,kind,a,label in rows:
        assert raw[k:k+4]==bytes(4) and a==(4 if k==54 else -4)
        dst = pc(b,va,k)
        if k not in SLOTS:
            assert kind==2 and "8ENV_LOCK" in label
            base = 0x64ffff0 if syms is None else syms[label]
            assert dst==base+4+a
            sec = im.elf.get_section_by_name(".bss")
            assert sec["sh_addr"]<=base and base+9<=sec["sh_addr"]+sec["sh_size"]
        else:
            base = dst
            assert kind==(4 if k==278 else 9)
            if syms is None:
                assert dst==SLOTS[k]
            if k==278:
                stub = im.read(dst,6)
                assert stub[:2]==b"\xff\x25" and imports[7,pc(stub,dst,2)]==label==IMPORTS[k]
            elif k in IMPORTS:
                assert imports[6,dst]==label==IMPORTS[k]
            else:
                fn = im.relative[dst]
                assert fn in im.frames and fn==(FUNCS[k] if syms is None else syms[label])
                print("relative",hex(dst),hex(fn))
        print(k,kind,a,label,hex(dst))
        placed[k:k+4] = struct.pack("<i",base+a-va-k)
    assert placed==b
    print(hex(va),digest(b),b.hex())
    return b,metadata(im,va)


def dispatch(im, va, obj, syms=None):
    raw, rows = obj
    b = im.body(va)
    assert len(raw)==len(b)==21 and references(decode(raw))==[11,17]
    assert raw[4:9].hex()=="4885ff7506"
    placed = bytearray(raw)
    for (k,kind,a,label),offset,expected in zip(rows,(11,17),(0x141e280,0x141e251),strict=True):
        assert (k,kind,a)==(offset,9,-4) and raw[k:k+4]==bytes(4)
        slot = pc(b,va,k)
        assert im.relative[slot]==(expected if syms is None else syms[label])
        assert im.relative[slot] in im.frames
        placed[k:k+4] = struct.pack("<i",slot+a-va-k)
        print("dispatch",hex(slot),hex(im.relative[slot]),label)
    assert placed==b
    print(im.frames[va],b.hex(),im.unwind(va))
    return b, im.unwind(va)


def build(root):
    folder = Path(root)/"paired"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    caller, = [v for n,v in syms.items() if n.endswith("19get_backtrace_style")]
    name, = [n for n in syms if "unix6getenv0B9_" in n]
    path, = sorted(folder.glob("tagged_arm_rmp.std-*.rcgu.o"))
    with path.open("rb") as f:
        obj = section(ELFFile(f),".text."+name)
    print("object",obj[0].hex())
    handler, = [n for n in syms if n.endswith("raw_vec12handle_error")]
    path, = sorted(folder.glob("tagged_arm_rmp.alloc-*.rcgu.o"))
    with path.open("rb") as f:
        alloc = section(ELFFile(f),".text.unlikely."+handler)
    print("alloc object",alloc[0].hex(),alloc[1])
    return obj,check(im,caller,syms[name],obj,syms),alloc,dispatch(im,syms[handler],alloc,syms)


if __name__=="__main__":
    print(SHA)
    assert len(sys.argv)==3 and Path(sys.argv[1]).resolve()!=Path(sys.argv[2]).resolve()
    obj,linked,alloc,other = build(sys.argv[1])
    assert (obj,linked,alloc,other)==build(sys.argv[2])
    im = Image(Path("artifacts/node/115/hl-node"),SHA)
    b,meta = check(im,VA,LOOKUP,obj)
    assert meta==linked[1]
    assert b[229:237].hex()=="bf010000004c89f6"
    handler = dispatch(im,FUNCS[239],alloc)
    assert handler[1]==other[1]
    print("dispatch raw",sum(x==y for x,y in zip(handler[0],other[0],strict=True)),"placed",len(handler[0]))
    for ins in decode(b):
        print(ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str or "-")
    print("raw",sum(x==y for x,y in zip(b,linked[0],strict=True)),"placed",len(b))
    import contextlib
    import io
    f = im.frames[LOOKUP]
    addresses = [VA+91, LOOKUP+13, LOOKUP+245, LOOKUP+297, f["lsda"]+12,
                 f["lsda"]+24, f["fde"]+17, f["cie"]+24, 0x63f0a50]
    addresses.extend(LOOKUP+k for k,*_ in obj[1])
    addresses.extend(FUNCS[239]+k for k in (7,11,17))
    bindings = dynamic(im)
    for addr in addresses:
        pos = next(im.elf.address_offsets(addr,1))
        old = im.read(addr,1)
        stream = im.elf.stream
        stream.seek(pos)
        stream.write(bytes([old[0]^1]))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                assert dispatch(im,FUNCS[239],alloc)==handler
                assert check(im,VA,LOOKUP,obj,bindings=bindings)==(b,meta)
        except (AssertionError,KeyError):
            print("rejected",hex(addr))
        else:
            raise AssertionError(hex(addr))
        finally:
            stream.seek(pos)
            stream.write(old)
    print("PASS controls",len(addresses))
