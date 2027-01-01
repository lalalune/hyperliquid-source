"""Bind allocation and cleanup failures in the linked action writer."""
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from census import Image, SHA, VA, digest, pc, decode

if not __debug__:
    raise RuntimeError("assertions required")

# Indices 0..12 compared, 13..16 terminal bindings only.
roles = ("alloc18handle_alloc_error", "26___rust_alloc_error_handler",
         "5alloc8rust_oom", "5alloc8rust_oom0z", "5alloc8rust_oom0B5_", "7process5abort",
         "16panic_in_cleanup", "26panic_nounwind_nobacktrace", "18panic_nounwind_fmt",
         "19panic_cannot_unwind", "14panic_nounwind", "17rust_begin_unwind",
         "13panic_handler0z", "5alloc4HOOK", "24default_alloc_error_hook",
         "14abort_internal.", "13panic_handler0B5_")
target = (0x141e251, 0x5c827a0, 0x5c9af00, 0x5c78370, 0x5c81140, 0x5c9b050,
          0x1680cab, 0x1680e40, 0x1680d00, 0x1680e23, 0x1680c90, 0x5c826c0,
          0x5c78380, 0x64fffb8, 0x5c9ad9a, 0x5c9fd70, 0x5c812d0)
edges = [(1,), (2,), (3,), (4,), (13,14,5), (15,), (None,7), (None,8),
         (11,9), (None,10), (None,8), (12,), (16,)]
messages = {6:b"panic in a destructor during cleanup", 9:b"panic in a function that cannot unwind"}
source = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/panicking.rs"


def root(im, writer, syntax, addrs):
    b = im.body(writer)
    site = pc(b, writer, 97)-writer+18
    assert b[site:site+2] == b"\xff\x15" and im.relative[pc(b, writer, site+2)] == syntax
    s = im.body(syntax)
    assert len(s) == 121
    print("writer", hex(writer+site), digest(b), "syntax", hex(syntax), digest(s))
    for k, ix in [(90,0),(117,6)]:
        slot = pc(s, syntax, k)
        assert s[k-2:k] == b"\xff\x15" and im.relative[slot] == addrs[ix]
        print(hex(syntax+k-2), hex(slot), hex(addrs[ix]))


def metadata(im, va, i):
    f = im.frames[va]
    if i != 8:
        return im.unwind(va)
    def read(key):
        a = f[key]
        return im.read(a, 4+int.from_bytes(im.read(a, 4), "little"))
    c, r = read("cie"), read("fde")
    assert c[18] == 0x9b and r[16] == 4 and pc(r, f["fde"], 17)-4 == f["lsda"]
    t = im.read(f["lsda"], 12)
    assert t.hex() == "ff9b090104230a2f017f0000"
    print("exception", c.hex(), r.hex(), t.hex())
    return c[:19]+c[23:], r[:4]+r[12:17]+r[21:], t


def extract(folder, names):
    result = {}
    for crate in ("core", "alloc", "std"):
        path, = sorted(folder.glob("tagged_arm_rmp."+crate+"-*.rcgu.o"))
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            for sec in elf.iter_sections():
                if not sec.name.startswith(".rela.text."):
                    continue
                n = sec.name.split(".")[-1]
                if n not in names[:len(edges)]:
                    continue
                i = names.index(n)
                assert i not in result
                raw = elf.get_section(sec["sh_info"]).data()
                table = elf.get_section(sec["sh_link"])
                rows = []
                for r in sec.iter_relocations():
                    sym = table.get_symbol(r["r_info_sym"])
                    label = sym.name or elf.get_section(sym["st_shndx"]).name
                    rows.append((r["r_offset"], r["r_info_type"], r["r_addend"], label))
                assert [ins.address + ins.size - 4 for ins in decode(raw) if "rip" in ins.op_str or ins.bytes[0] == 0xe8] == [k for k,*_ in rows]
                result[i] = raw, rows
                print("object", i, n, raw.hex(), rows)
    return [result[i] for i in range(len(edges))]


def check(im, addrs, i, obj, b, verbose=True):
    va = addrs[i]
    raw, rows = obj
    placed = bytearray(raw)
    for (k,kind,add,name), dest in zip(rows, edges[i], strict=True):
        assert add == -4 and raw[k:k+4] == bytes(4)
        dst = pc(b, va, k)
        if dest is None:
            assert kind == 2
            if i in messages:
                assert ".rodata" in name
                data = im.read(dst, len(messages[i]))
                assert data == messages[i]
            else:
                assert ".data.rel.ro" in name
                n, line, col = struct.unpack("<QII", im.read(dst+8, 16))
                data = (im.read(im.relative[dst], n), line, col)
                assert data == (source, {7:233,10:225}[i], 5)
        else:
            assert roles[dest] in name
            if i in (3,5,12):
                assert kind == 4 and raw[k-1] == 232 and dst == addrs[dest]
            else:
                assert kind == 9 and im.relative[dst] == addrs[dest]
            data = hex(addrs[dest])
        if verbose:
            print(k, hex(dst), data)
        placed[k:k+4] = struct.pack("<i", dst+add-va-k)
    assert placed == b


def run(im, addrs, objs):
    bss = im.elf.get_section_by_name(".bss")
    start, size = bss["sh_addr"], bss["sh_size"]
    assert bss["sh_type"] == "SHT_NOBITS" and start <= addrs[13] <= start+size-8
    print("hook storage", hex(addrs[13]), "bss", hex(start), hex(start+size))
    records = []
    for i,obj in enumerate(objs):
        va = addrs[i]
        b = im.body(va)
        meta = metadata(im, va, i)
        print(i, hex(va), im.frames[va], digest(b), b.hex(), meta)
        check(im, addrs, i, obj, b)
        records.append((b,meta))
    return records


def build(path):
    folder = Path(path)/"ordinary"
    im = Image(folder/"tagged_arm_rmp")
    syms = {s.name:s["st_value"] for s in im.elf.get_section_by_name(".symtab").iter_symbols()}
    def find(role):
        n, = [n for n in syms if (n.endswith(role) if role in (roles[2], roles[10], roles[14]) else role in n)]
        return n
    names = [find(role) for role in roles]
    addresses = [syms[n] for n in names]
    root(im, syms[find("TrailingStopOrderAction")], syms[find("5Error6syntax17h")], addresses)
    objs = extract(folder, names)
    return objs, run(im, addresses, objs)


assert len(sys.argv) == 3 and Path(sys.argv[1]).resolve() != Path(sys.argv[2]).resolve()
print(SHA)
objs, linked = build(sys.argv[1])
assert (objs, linked) == build(sys.argv[2])
node = Image(Path("artifacts/node/115/hl-node"), SHA)
root(node, VA, 0x5c54800, target)
records = run(node, target, objs)
total = equal = controls = 0
for i, ((b,meta),(other,ref)) in enumerate(zip(records,linked,strict=True)):
    if i == 8:
        assert ref == (meta[0], bytes.fromhex("20000000")+meta[1][4:]+bytes(4), meta[2])
        print("source FDE has four additional DW_CFA_nop bytes")
    else:
        assert meta == ref
    raw = sum(a == c for a,c in zip(b, other, strict=True))
    print(roles[i], raw, len(b))
    total += len(b)
    equal += raw
    for k in [0, *[k for k,*_ in objs[i][1]], *([13,36] if i == 4 else [])]:
        edited = bytearray(b)
        edited[k] ^= 1
        try:
            check(node, target, i, objs[i], edited, False)
        except (AssertionError, KeyError, StopIteration):
            controls += 1
            print("rejected", hex(target[i]+k))
        else:
            raise AssertionError((i,k))
for i, offset in [(6,0), (9,37), (7,16), (10,20)]:
    b = records[i][0]
    dst = pc(b, target[i], objs[i][1][0][0])+offset
    pos = next(node.elf.address_offsets(dst, 1))
    old = node.read(dst, 1)
    node.elf.stream.seek(pos)
    node.elf.stream.write(bytes([old[0]^1]))
    try:
        check(node, target, i, objs[i], b, False)
    except AssertionError:
        controls += 1
        print("rejected data", hex(dst))
    else:
        raise AssertionError(dst)
    finally:
        node.elf.stream.seek(pos)
        node.elf.stream.write(old)
print("PASS raw", equal, "placed", total, "controls", controls)
