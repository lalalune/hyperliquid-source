"""Follow the syntax failure fallback into the linked std allocation hook."""
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, pc, decode, references, digest

if not __debug__:
    raise RuntimeError("assertions required")

HOOK = "24default_alloc_error_hook"
TARGET = [0x650005a, 0x1689420, 0x4443c8, 0x5cad560, 0x5c731f0,
          0x1689420, 0x430e1e, 0x5cad560, 0x5c731f0, 0x5c9d130,
          0x5c9af30, 0x948708, 0x5ca58d0, 0x43b857, 0x5cad560,
          0x5c731f0, 0x5ca58d0, 0x43b857, 0x5cad560, 0x5c731f0,
          0x949141, 0x5cad560, 0x5c731f0, 0x6500080, 0x5c74d60,
          0x6500080, 0x5c74d60, 0x63f0a50]
LENGTH = {51:96, 109:39, 195:2, 247:2, 277:78}


def section(elf, name):
    rel = elf.get_section_by_name(".rela"+name)
    syms = elf.get_section(rel["sh_link"])
    rows = []
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        label = sym.name or elf.get_section(sym["st_shndx"]).name
        rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
    return elf.get_section(rel["sh_info"]).data(), rows


def read_object(folder, name):
    path, = sorted(folder.glob("tagged_arm_rmp.std-*.rcgu.o"))
    with path.open("rb") as f:
        elf = ELFFile(f)
        raw, rows = section(elf, ".text."+name)
        table, jumps = section(elf, ".rodata."+name)
    assert references(decode(raw)) == [k for k,*_ in rows]
    assert table == bytes(16)
    assert jumps == [(i*4,2,a+i*4,".text."+name)
                     for i,a in enumerate([170,222,274,307])]
    print("object", raw.hex(), rows, jumps)
    return raw, rows, jumps


def metadata(im, va):
    f = im.frames[va]
    c, r, t = im.read(f["cie"],32), im.read(f["fde"],44), im.read(f["lsda"],21)
    assert c[:4] == bytes.fromhex("1c000000") and c[18] == 155
    assert r[:4] == bytes.fromhex("28000000") and r[16] == 4
    assert pc(r,f["fde"],17)-4 == f["lsda"]
    assert t.hex() == "ffff011100910100009101a201cb0200b302320000"
    print("frame", f, c.hex(), r.hex(), t.hex())
    return c[:19]+c[23:], r[:4]+r[12:17]+r[21:], t


def check(im, va, obj, body, symbols=None, verbose=True):
    raw, rows, jumps = obj
    placed = bytearray(raw)
    data = {}
    for (k,kind,add,label), expected in zip(rows,TARGET,strict=True):
        assert add == -4 and raw[k:k+4] == bytes(4)
        dst = pc(body,va,k)
        actual = im.relative[dst] if kind == 9 else dst
        assert kind in (2,4,9)
        if symbols is None:
            assert actual == expected
        if k in LENGTH:
            assert kind == 2
            data[k] = im.read(dst,LENGTH[k])
        elif k == 157:
            assert kind == 2 and label.endswith(HOOK)
            table = im.read(dst,16)
            assert table == b"".join(struct.pack("<i",va+a-dst-j) for j,_,a,_ in jumps)
            if verbose:
                print("table",table.hex())
        elif k == 353:
            assert label == "_Unwind_Resume" and kind == 4
            stub = im.read(dst,6)
            assert stub[:2] == b"\xff\x25"
            rel = im.elf.get_section_by_name(".rela.plt")
            r, = [r for r in rel.iter_relocations() if r["r_offset"] == pc(stub,dst,2)]
            assert r["r_info_type"] == 7
            assert im.elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"]).name == label
        else:
            if symbols is not None:
                assert symbols[label.removeprefix(".text.").removeprefix(".bss.")] == actual
            if kind == 2:
                sec = im.elf.get_section_by_name(".bss")
                assert sec["sh_addr"] <= actual < sec["sh_addr"] + sec["sh_size"]
            else:
                assert actual in im.frames
        if verbose:
            print(k,hex(dst),hex(actual),data.get(k,"-"))
        placed[k:k+4] = struct.pack("<i",dst+add-va-k)
    assert placed == body
    return data


def run(im, va, caller, obj, symbols=None):
    b = im.body(caller)
    assert b[13:18].hex() == "7507488b0d" and b[36:38] == b"\xff\xd1"
    assert im.relative[pc(b,caller,18)] == va
    body = im.body(va)
    print("caller",hex(caller),b.hex(),"hook",hex(va),digest(body),body.hex())
    return body, metadata(im,va), check(im,va,obj,body,symbols)


def build(folder):
    folder = Path(folder)/"ordinary"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    hook, = [s for s in syms if s.endswith(HOOK)]
    caller, = [v for s,v in syms.items() if s.endswith("rust_oom0B5_")]
    obj = read_object(folder,hook)
    return obj, run(im,syms[hook],caller,obj,syms)


if __name__ == "__main__":
    print(SHA)
    assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
    obj, linked = build(sys.argv[1])
    repeat, second = build(sys.argv[2])
    assert obj == repeat and linked[1:] == second[1:]
    drift = [i for i,(x,y) in enumerate(zip(linked[0],second[0],strict=True)) if x != y]
    assert all(any(k <= i < k+4 for k in LENGTH) for i in drift)
    print("linked literal displacement differences",drift)
    im = Image(Path("artifacts/node/115/hl-node"),SHA)
    va = 0x5c9ad9a
    body, meta, data = run(im,va,0x5c81140,obj)
    assert (meta,data) == linked[1:]
    flips = [va+k for k in [13,21,168,170,222,274,307,331]+[r[0] for r in obj[1]]]
    flips += [0x948708+k for k in range(0,16,4)]
    flips += [0x4443c8+45,0x430e1e,0x43b857,0x949141+77,im.frames[va]["lsda"]+13]
    for addr in flips:
        offset = next(im.elf.address_offsets(addr,1))
        orig = im.read(addr,1)
        stream = im.elf.stream
        stream.seek(offset)
        stream.write(bytes([orig[0]^1]))
        try:
            assert check(im,va,obj,im.body(va),verbose=False) == data
            assert metadata(im,va) == meta
        except (AssertionError,KeyError,StopIteration):
            print("rejected",hex(addr))
        else:
            raise AssertionError(hex(addr))
        finally:
            stream.seek(offset)
            stream.write(orig)
    print("PASS raw",sum(a==b for a,b in zip(body,linked[0],strict=True)),
          "placed",len(body),"controls",len(flips))
