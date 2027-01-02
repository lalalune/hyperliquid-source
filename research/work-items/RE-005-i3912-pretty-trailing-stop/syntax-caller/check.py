"""Verify the selector with the second caller retained, without running either ELF."""
from pathlib import Path
import sys
import struct

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"syntax-hook"))
from replay import Image, SHA, ELFFile, section, decode, references, pc, digest

VA = 0x5c9af30
BINDINGS = (0x64fffc0, 0x5c81950, 0x5c74b90, 0x635de30, 0x64fffc0)


def check(im, va, obj, symbols=None):
    raw, rows = obj
    b = im.body(va)
    assert len(raw) == len(b) == 252
    assert references(decode(raw)) == [k for k,*_ in rows] == [19,97,119,189,200]
    assert [r[1] for r in rows] == [2,4,4,9,2]
    placed = bytearray(raw)
    for (k,kind,a,label),expected in zip(rows,BINDINGS,strict=True):
        assert a == -4 and raw[k:k+4] == bytes(4)
        dst = pc(b,va,k)
        actual = im.relative[dst] if kind == 9 else dst
        if symbols is not None:
            expected = symbols[label.removeprefix(".bss.")]
        assert actual == expected
        if kind == 2:
            sec = im.elf.get_section_by_name(".bss")
            assert sec["sh_addr"] <= actual < sec["sh_addr"]+sec["sh_size"]
        else:
            assert actual in im.frames
        if isinstance(raw,bytes): print(k,label,hex(dst),hex(actual))
        placed[k:k+4] = struct.pack("<i",dst+a-va-k)
    assert b == placed
    print("selector",hex(va),im.frames[va],b.hex(),digest(b),im.unwind(va))
    hook = 0x5c9ad9a if symbols is None else next(v for n,v in symbols.items()
                                                 if n.endswith("24default_alloc_error_hook"))
    h = im.body(hook)
    assert h[145:147] == bytes.fromhex("ff15") and im.relative[pc(h,hook,147)] == va
    dest = pc(b,va,97)
    helper = im.body(dest)
    assert b[89:96].hex() == "488d9550feffff"
    assert len(helper) == 303 and helper[11:14].hex() == "4989d6"
    print("hook",hex(hook+145),h[145:151].hex(),"lookup",hex(dest),im.frames[dest],helper[:17].hex())
    return b,im.unwind(va)


def build(root):
    folder = Path(root)/"paired"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    name, = [n for n in syms if n.endswith("19get_backtrace_style")]
    path, = sorted(folder.glob("tagged_arm_rmp.std-*.rcgu.o"))
    with path.open("rb") as f:
        obj = section(ELFFile(f),".text."+name)
    extra, = [v for n,v in syms.items() if "3std3env6var_os17h" in n]
    code = im.body(extra)
    calls = [i.address for i in decode(code) if i.bytes[0] == 232 and
             pc(code, extra, i.address+1) == syms[obj[1][1][3]]]
    assert calls == [136]
    print("additional caller",im.frames[extra],hex(extra+136),code[120:141].hex())
    print("object",obj[0].hex(),obj[1])
    return obj,check(im,syms[name],obj,syms)


if __name__ == "__main__":
    assert len(sys.argv)==3 and Path(sys.argv[1]).resolve()!=Path(sys.argv[2]).resolve()
    print(SHA)
    obj,linked = build(sys.argv[1])
    assert (obj,linked) == build(sys.argv[2])
    im = Image(Path("artifacts/node/115/hl-node"),SHA)
    b,u = check(im,VA,obj)
    assert u == linked[1]
    for k in range(len(b)):
        changed = bytearray(obj[0])
        changed[k] ^= 1
        try:
            check(im,VA,(changed,obj[1]))
        except AssertionError:
            continue
        raise AssertionError(k)
    print("linked raw",sum(x==y for x,y in zip(b,linked[0],strict=True)),
          "placed 252/252, single-bit differences detected at all 252 offsets")
