"""Follow the trailingStop end call and place its six object relocations."""
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, VA, SHA, NAMES, epoch, digest, decode, references, pc, memcopy

if not __debug__:
    raise RuntimeError("assertions required")

END = 0x4719120
ROLE = "SerializeStruct$GT$3end17h"


def follow(im, start, site, prefix):
    caller = im.body(start)
    assert caller[site-len(prefix):site+1] == prefix+b"\xe8"
    assert caller[site+5:site+7] == b"\x31\xc0"
    dest = pc(caller, start, site+1)
    print("caller", im.frames[start], digest(caller), hex(start+site),
          caller[site-len(prefix):site+7].hex(), hex(dest))
    return dest


def extract(folder, label):
    path, = sorted(folder.glob("tagged_arm_rmp.tagged_arm_rmp.*.rcgu.o"))
    with path.open("rb") as stream:
        obj = ELFFile(stream)
        table = obj.get_section_by_name(".rela"+label)
        symbols = obj.get_section(table["sh_link"])
        raw = obj.get_section(table["sh_info"]).data()
        rows = []
        for r in table.iter_relocations():
            s = symbols.get_symbol(r["r_info_sym"])
            rows.append((r["r_offset"], r["r_info_type"], r["r_addend"],
                         s.name or obj.get_section(s["st_shndx"]).name))
    assert len(raw) == 330
    assert references(decode(raw)) == [k for k, *_ in rows] == [124, 189, 271, 304, 320, 326]
    print("object", digest(raw), raw.hex(), rows)
    return raw, rows


def place(im, base, obj, reserve, panic, body, verbose=True):
    raw, rows = obj
    node = base == END
    roles = ["memcpy"] + ["do_reserve_and_handle"]*3 + ["data.rel.ro", "panic_const_sub_overflow"]
    placed = bytearray(raw)
    if verbose:
        print(hex(base), im.frames[base], digest(body), body.hex())
    for (k, kind, add, label), typ, role in zip(rows, [9,4,4,4,2,9], roles, strict=True):
        assert kind == typ and add == -4 and role in label and raw[k:k+4] == bytes(4)
        dst = pc(body, base, k)
        if k == 124:
            assert body[121:124].hex() == "488b2d" and body[152:154].hex() == "ffd5"
            assert not node or dst == 0x64df508
            memcopy(im, dst)
        elif kind == 4:
            assert body[k-1] == 232 and dst == reserve
        elif k == 320:
            assert not node or dst == 0x6493848
            n, line, col = struct.unpack("<QII", im.read(dst+8, 16))
            assert (line, col) == ((2032, 9) if node else (2048, 9))
            path = im.read(im.relative[dst], n)
            assert path.endswith(b"/src/ser.rs")
            if verbose:
                print("location", digest(path), line, col)
        else:
            assert not node or dst == 0x64df848
            assert im.relative[dst] == panic
            p = im.body(panic)
            assert p[7:10].hex() == "488d3d" and p[14:19].hex() == "be43000000"
            msg = pc(p, panic, 10)
            assert im.read(msg, 33) == b"attempt to subtract with overflow"
            if verbose:
                print("panic", hex(panic), p.hex(), hex(msg), im.read(msg, 33))
        if verbose:
            print(k, hex(dst))
        placed[k:k+4] = struct.pack("<i", dst+add-(base+k))
    assert placed == body


def build(folder):
    folder = Path(folder)/"ordinary"
    im, start, _, _, rows = epoch.candidate(folder, NAMES[0])
    row, = [r for r in rows if ROLE in r["symbol"]]
    assert (row["offset"], row["kind"], row["addend"]) == (1382, 4, -4)
    addr = follow(im, start, 1381, bytes.fromhex("41c6442420014889e7"))
    syms = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_size"]}
    assert syms[row["symbol"].removeprefix(".text.")] == addr
    obj = extract(folder, row["symbol"])
    reserve = syms[obj[1][1][3].removeprefix(".text.unlikely.")]
    panic = syms[obj[1][-1][3]]
    place(im, addr, obj, reserve, panic, im.body(addr))
    assert im.unwind(addr) == node.unwind(END)
    return obj, im.body(addr)


assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
node = Image(Path("artifacts/node/115/hl-node"), SHA)
print(SHA)
assert follow(node, VA, 1679, bytes.fromhex("41c64720014889e7")) == END
target = node.body(END)
baseline = Image(Path("work/i3912fresh/ordinary/tagged_arm_rmp"))
old, = [s["st_size"] for s in baseline.elf.get_section_by_name(".symtab").iter_symbols()
        if ROLE in s.name and s["st_size"]]
assert old == 323
print("baseline", old)
obj, linked = build(sys.argv[1])
assert (obj, linked) == build(sys.argv[2])
place(node, END, obj, 0x43bd910, 0x1681e40, target)
print("raw linked", sum(a == b for a,b in zip(target, linked, strict=True)), "relocated", len(target))
for k in [14, 24, 42, 93, 114, 124, 189, 216, 239, 271, 304, 320, 326]:
    changed = bytearray(target)
    changed[k] ^= 1
    try:
        place(node, END, obj, 0x43bd910, 0x1681e40, changed, False)
    except AssertionError:
        print("rejected", k)
    else:
        raise AssertionError(k)
print("PASS")
