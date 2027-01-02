"""Static comparison of the pretty writer's reserve and failure chain."""
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/"escape-bindings"))
from replay import Image, VA, SHA, pc, digest, decode, references, symbol, escape

if not __debug__:
    raise RuntimeError("assertions required")

roles = ["do_reserve_and_handle17h", "11finish_grow17h", "raw_vec12handle_error",
         "raw_vec17capacity_overflow", "alloc18handle_alloc_error", "_rjem_rallocx",
         "_rjem_realloc", "_rjem_mallocx", "_rjem_malloc", "panicking9panic_fmt",
         "__rust_alloc_error_handler"]
target = [0x43bd910, 0x43bd550, 0x141e264, 0x141e280, 0x141e251, 0x635a790,
          0x635a7a0, 0x63577f0, 0x6355830, 0x1680e80, 0x5c827a0]
# None denotes the literal and location LEAs.
edges = [[2, 1, 2], [5, 6, 7, 8], [3, 4], [None, None, 9], [10]]


def obj_section(folder, index):
    pattern = "tagged_arm_rmp." + ("tagged_arm_rmp.*" if index < 2 else "alloc-*") + ".rcgu.o"
    found = []
    for path in sorted(folder.glob(pattern)):
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sec in elf.iter_sections():
                if sec.name.startswith(".rela.text.") and roles[index] in sec.name:
                    table = elf.get_section(sec["sh_link"])
                    rows = []
                    for r in sec.iter_relocations():
                        sym = table.get_symbol(r["r_info_sym"])
                        name = sym.name or elf.get_section(sym["st_shndx"]).name
                        assert r["r_addend"] == -4
                        rows.append((r["r_offset"], r["r_info_type"], name))
                    found.append((elf.get_section(sec["sh_info"]).data(), rows))
    (data, rows), = found
    assert references(decode(data)) == [k for k, _, _ in rows]
    print("object", roles[index], digest(data), rows)
    return data, rows


def compare(im, addrs, index, obj, body, verbose=True):
    raw, rows = obj
    base = addrs[index]
    rebuilt = bytearray(raw)
    assert len(body) == len(raw)
    if verbose:
        print(hex(base), im.frames[base], digest(body), body.hex())
    for (k, kind, name), role in zip(rows, edges[index], strict=True):
        dst = pc(body, base, k)
        if role is None:
            assert kind == 2
            if k == 7:
                assert ".rodata" in name and im.read(dst, 17) == b"capacity overflow"
            else:
                assert k == 14 and ".data.rel.ro" in name
                n, line, col = struct.unpack("<QII", im.read(dst+8, 16))
                path = im.read(im.relative[dst], n)
                assert (line, col) == (28, 5)
                assert path == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/raw_vec/mod.rs"
                if verbose:
                    print("location", hex(im.relative[dst]), path, line, col)
        else:
            assert roles[role] in name
            if kind == 4:
                assert raw[k-1] == 232 and dst == addrs[role]
            else:
                assert kind == 9 and raw[k-2:k] == b"\xff\x15"
                assert im.relative.get(dst) == addrs[role]
        if verbose:
            print("field", k, hex(dst), hex(addrs[role]) if role is not None else "data")
        rebuilt[k:k+4] = struct.pack("<i", dst-(base+k+4))
    assert rebuilt == body


def callers(im, writer, reserve):
    esc, _, _, dest = escape(im, writer == VA)
    assert dest == reserve
    for start, count in [(writer, 27), (esc, 4)]:
        b = im.body(start)
        sites = [hex(start+i.address) for i in decode(b)
                 if i.bytes[0] == 232 and pc(b, start, i.address+1) == reserve]
        assert len(sites) == count
        print("direct reserve", count, sites)


def build(folder):
    folder = Path(folder)/"ordinary"
    im = Image(folder/"tagged_arm_rmp")
    symbols = {s.name: s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols() if s["st_size"]}
    a = []
    for role in roles:
        matches = [v for name, v in symbols.items() if (name == role if role.startswith("_rjem") else role in name)]
        assert len(matches) == 1, role
        a.append(matches[0])
    print("driver", digest((folder/"driver.rs").read_bytes()))
    for x in a[:2]:
        print(hex(x), len(im.body(x)), digest(im.body(x)))
    return folder, im, a


print("RE-005 #3912", SHA)
node = Image(Path("artifacts/node/115/hl-node"), SHA)
callers(node, VA, target[0])
assert len(sys.argv) == 5 and len({Path(p).resolve() for p in sys.argv[1:]}) == 4
for directory, lengths in zip(sys.argv[1:3], [(127, 206), (142, 206)]):
    folder, im, a = build(directory)
    assert tuple(len(im.body(x)) for x in a[:2]) == lengths
    callers(im, symbol(im, "TrailingStopOrderAction"), a[0])

results = []
for directory in sys.argv[3:]:
    folder, im, a = build(directory)
    callers(im, symbol(im, "TrailingStopOrderAction"), a[0])
    bodies = []
    for index in range(5):
        obj = obj_section(folder, index)
        t, s = target[index], a[index]
        expected, actual = node.body(t), im.body(s)
        compare(node, target, index, obj, expected)
        compare(im, a, index, obj, actual)
        assert node.unwind(t) == im.unwind(s)
        diff = [i for i, (x, y) in enumerate(zip(expected, actual, strict=True)) if x != y]
        print(roles[index], "raw equal", len(actual)-len(diff), "of", len(actual),
              "differences", diff, "relocated equal", len(actual))
        bodies.append(actual)
        for pos in [[10, 19, 49, 96], [78, 111, 168], [7, 17], [18], [15]][index]:
            bad = bytearray(expected)
            bad[pos] ^= 1
            try:
                compare(node, target, index, obj, bad, False)
            except AssertionError:
                print("rejected", hex(t+pos))
            else:
                raise AssertionError("mutation accepted")
    results.append(bodies)
assert results[0] == results[1]
print("PASS")
