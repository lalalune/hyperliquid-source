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
    if not (c[:4].hex()=="1c000000" and c[18]==155 and r[:4].hex()=="2c000000"):
        raise AssertionError()
    if not (r[16]==4 and pc(r,f["fde"],17)-4==f["lsda"]):
        raise AssertionError()
    if not (t.hex()=="ff9b1d011600e5010000e5010ef50100f3012700009a020da902017f00000000"):
        raise AssertionError()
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
    if not (code[89:97].hex()=="488d9550feffffe8" and pc(code,caller,97)==va):
        raise AssertionError()
    b = im.body(va)
    raw, rows = obj
    if not (len(raw)==len(b)==303):
        raise AssertionError()
    if not (references(decode(raw))==[k for k,*_ in rows]==sorted([19,41,54,167,199,217,257,285,*SLOTS])):
        raise AssertionError()
    placed = bytearray(raw)
    imports = dynamic(im) if bindings is None else bindings
    for k,kind,a,label in rows:
        if not (raw[k:k+4]==bytes(4) and a==(4 if k==54 else -4)):
            raise AssertionError()
        dst = pc(b,va,k)
        if k not in SLOTS:
            if not (kind==2 and "8ENV_LOCK" in label):
                raise AssertionError()
            base = 0x64ffff0 if syms is None else syms[label]
            if not (dst==base+4+a):
                raise AssertionError()
            sec = im.elf.get_section_by_name(".bss")
            if not (sec["sh_addr"]<=base and base+9<=sec["sh_addr"]+sec["sh_size"]):
                raise AssertionError()
        else:
            base = dst
            if not (kind==(4 if k==278 else 9)):
                raise AssertionError()
            if syms is None:
                if not (dst==SLOTS[k]):
                    raise AssertionError()
            if k==278:
                stub = im.read(dst,6)
                if not (stub[:2]==b"\xff\x25" and imports[7,pc(stub,dst,2)]==label==IMPORTS[k]):
                    raise AssertionError()
            elif k in IMPORTS:
                if not (imports[6,dst]==label==IMPORTS[k]):
                    raise AssertionError()
            else:
                fn = im.relative[dst]
                if not (fn in im.frames and fn==(FUNCS[k] if syms is None else syms[label])):
                    raise AssertionError()
                print("relative",hex(dst),hex(fn))
        print(k,kind,a,label,hex(dst))
        placed[k:k+4] = struct.pack("<i",base+a-va-k)
    if not (placed==b):
        raise AssertionError()
    print(hex(va),digest(b),b.hex())
    return b,metadata(im,va)


def dispatch(im, va, obj, syms=None):
    raw, rows = obj
    b = im.body(va)
    if not (len(raw)==len(b)==21 and references(decode(raw))==[11,17]):
        raise AssertionError()
    if not (raw[4:9].hex()=="4885ff7506"):
        raise AssertionError()
    placed = bytearray(raw)
    for (k,kind,a,label),offset,expected in zip(rows,(11,17),(0x141e280,0x141e251),strict=True):
        if not ((k,kind,a)==(offset,9,-4) and raw[k:k+4]==bytes(4)):
            raise AssertionError()
        slot = pc(b,va,k)
        if not (im.relative[slot]==(expected if syms is None else syms[label])):
            raise AssertionError()
        if not (im.relative[slot] in im.frames):
            raise AssertionError()
        placed[k:k+4] = struct.pack("<i",slot+a-va-k)
        print("dispatch",hex(slot),hex(im.relative[slot]),label)
    if not (placed==b):
        raise AssertionError()
    print(im.frames[va],b.hex(),im.unwind(va))
    return b, im.unwind(va)


def build(root):
    folder = Path(root)/"paired"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    caller, = [v for n,v in syms.items() if n.endswith("19get_backtrace_style")]
    name, = [n for n in syms if "unix6getenv0B9_" in n]
    path, = folder.glob("tagged_arm_rmp.std-*.rcgu.o")
    with path.open("rb") as f:
        obj = section(ELFFile(f),".text."+name)
    print("object",obj[0].hex())
    handler, = [n for n in syms if n.endswith("raw_vec12handle_error")]
    path, = folder.glob("tagged_arm_rmp.alloc-*.rcgu.o")
    with path.open("rb") as f:
        alloc = section(ELFFile(f),".text.unlikely."+handler)
    print("alloc object",alloc[0].hex(),alloc[1])
    return obj,check(im,caller,syms[name],obj,syms),alloc,dispatch(im,syms[handler],alloc,syms)


if __name__=="__main__":
    print(SHA)
    if not (len(sys.argv)==3 and Path(sys.argv[1]).resolve()!=Path(sys.argv[2]).resolve()):
        raise AssertionError()
    obj,linked,alloc,other = build(sys.argv[1])
    if not ((obj,linked,alloc,other)==build(sys.argv[2])):
        raise AssertionError()
    im = Image(Path("artifacts/node/115/hl-node"),SHA)
    b,meta = check(im,VA,LOOKUP,obj)
    if not (meta==linked[1]):
        raise AssertionError()
    if not (b[229:237].hex()=="bf010000004c89f6"):
        raise AssertionError()
    handler = dispatch(im,FUNCS[239],alloc)
    if not (handler[1]==other[1]):
        raise AssertionError()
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
                if not (dispatch(im,FUNCS[239],alloc)==handler):
                    raise AssertionError()
                if not (check(im,VA,LOOKUP,obj,bindings=bindings)==(b,meta)):
                    raise AssertionError()
        except (AssertionError,KeyError):
            print("rejected",hex(addr))
        else:
            raise AssertionError(hex(addr))
        finally:
            stream.seek(pos)
            stream.write(old)
    print("PASS controls",len(addresses))
