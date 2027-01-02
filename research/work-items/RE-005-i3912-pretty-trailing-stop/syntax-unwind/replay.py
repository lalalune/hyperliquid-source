"""Static trailingStop syntax failure and nested cleanup comparison."""
import contextlib
import io
import struct
import sys
from pathlib import Path
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, digest, decode, references, pc

if not __debug__:
    raise RuntimeError("requires assertions")

START = (0x5c54800, 0x5c548e0)
KEY = ("5Error6syntax17h", "49drop_in_place$LT$serde_json..error..ErrorImpl")
SLOTS = {0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4c0: 0x1680cab,
         0x64df4a0: 0x635de30}
DEST = ((0x64df480, 0x64df490, START[1], 0x63f0a50, 0x64df4c0),
        (0x64df4a0,)*4 + (0x63f0a50,))
ROLES = [("_rjem_malloc", "handle_alloc_error", KEY[1], "_Unwind_Resume", "panic_in_cleanup"),
         ("_rjem_sdallocx",)*4 + ("_Unwind_Resume",)]
TABLE = [bytes.fromhex("ff9b11010c4e106000630873016b0e00007f000000000000"),
         bytes.fromhex("ffff010a5c05a80100618e010000")]


def metadata(im, addr, ix):
    f = im.frames[addr]
    def record(key):
        a = f[key]
        return im.read(a, 4+int.from_bytes(im.read(a, 4), "little"))
    c, r = record("cie"), record("fde")
    assert c[8:14] == b"\x01zPLR\x00" and c[18] == 0x9b and r[16] == 4
    slot = pc(c, f["cie"], 19)-4
    personality = im.relative[slot]
    assert pc(r, f["fde"], 17)-4 == f["lsda"]
    data = im.read(f["lsda"], len(TABLE[ix]))
    print(f, c.hex(), hex(slot), hex(personality), r.hex(), data.hex())
    assert data == TABLE[ix]
    return c[:19]+c[23:], r[:4]+r[12:17]+r[21:], data


def objects(folder):
    result = {}
    for p in sorted(folder.glob("*serde_json*.o")):
        with p.open("rb") as stream:
            obj = ELFFile(stream)
            for section in obj.iter_sections():
                if not section.name.startswith(".rela.text."):
                    continue
                for ix, key in enumerate(KEY):
                    if key not in section.name:
                        continue
                    assert ix not in result
                    raw = obj.get_section(section["sh_info"]).data()
                    symbols = obj.get_section(section["sh_link"])
                    rows = []
                    for r in section.iter_relocations():
                        s = symbols.get_symbol(r["r_info_sym"])
                        name = s.name or obj.get_section(s["st_shndx"]).name
                        rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], name))
                    assert [k for k,*_ in rows] == references(decode(raw))
                    print(section.name, digest(raw), raw.hex(), rows)
                    result[ix] = raw, rows
    return [result[i] for i in range(2)]


def resume(im, va):
    stub = im.read(va, 6)
    assert stub[:2] == b"\xff\x25"
    slot = pc(stub, va, 2)
    table = im.elf.get_section_by_name(".rela.plt")
    rel, = [r for r in table.iter_relocations() if r["r_offset"] == slot]
    assert rel["r_info_type"] == 7
    assert im.elf.get_section(table["sh_link"]).get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume"
    print("resume", hex(va), stub.hex(), hex(slot))


def compare(im, ix, addr, obj, targets):
    raw, rows = obj
    placed = bytearray(raw)
    for (k, kind, add, name), dst, role in zip(rows, targets, ROLES[ix], strict=True):
        assert role in name and add == -4 and raw[k:k+4] == bytes(4)
        assert kind == (4 if role in (KEY[1], "_Unwind_Resume") else 9)
        placed[k:k+4] = struct.pack("<i", dst+add-(addr+k))
    b = im.body(addr)
    assert placed == b
    print(hex(addr), digest(b), b.hex(), [hex(d) for d in targets])
    return b, metadata(im, addr, ix)


def build(path):
    folder = Path(path)/"ordinary"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    starts = [next(v for n,v in syms.items() if key in n) for key in KEY]
    writer, = [v for n,v in syms.items() if "TrailingStopOrderAction" in n and "serialize" in n]
    edge(im, writer, starts[0])
    objs = objects(folder)
    records = []
    for ix, addr in enumerate(starts):
        targets = []
        for k, _, _, name in objs[ix][1]:
            dst = pc(im.body(addr), addr, k)
            if name == "_Unwind_Resume":
                resume(im, dst)
            elif KEY[1] in name:
                assert dst == starts[1] == syms[name.removeprefix(".text.")]
            else:
                assert im.relative[dst] == syms[name]
            targets.append(dst)
        records.append(compare(im, ix, addr, objs[ix], targets))
    return objs, records


def edge(im, writer, syntax):
    b = im.body(writer)
    assert b[93:97].hex() == "a8010f85"
    start = pc(b, writer, 97)-writer
    assert b[start:start+20].hex() == "48c74424200a000000488d7c242031f631d2ff15"
    slot = pc(b, writer, start+20)
    assert im.relative[slot] == syntax
    assert b[start+24:start+26].hex() == "ebd7" and b[start-15:start].hex() == "4883c4485b415c415d415e415f5dc3"
    print("caller", hex(writer), digest(b), b[93:101].hex(), hex(writer+start),
          b[start-15:start+26].hex(), hex(slot), hex(syntax))


assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
print(SHA)
objects1, records = build(sys.argv[1])
assert (objects1, records) == build(sys.argv[2])
node = Image(Path("artifacts/node/115/hl-node"), SHA)
edge(node, VA, START[0])
for slot, addr in SLOTS.items():
    assert node.relative[slot] == addr
    print("binding", hex(slot), hex(addr))
resume(node, 0x63f0a50)
for i, addr in enumerate(START):
    linked, meta = records[i]
    b, actual = compare(node, i, addr, objects1[i], DEST[i])
    assert actual == meta
    print("raw", sum(a == z for a,z in zip(b, linked, strict=True)), "placed", len(b))
    f = node.frames[addr]
    for a in [addr, *(addr+k for k,*_ in objects1[i][1]), f["lsda"]+6, f["lsda"]+8,
              f["fde"]+22]:
        off = next(node.elf.address_offsets(a, 1))
        old = node.read(a, 1)
        node.elf.stream.seek(off)
        node.elf.stream.write(bytes([old[0]^1]))
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                assert compare(node, i, addr, objects1[i], DEST[i])[1] == meta
        except AssertionError:
            print("rejected", hex(a))
        else:
            raise AssertionError(a)
        finally:
            node.elf.stream.seek(off)
            node.elf.stream.write(old)
print("PASS")
