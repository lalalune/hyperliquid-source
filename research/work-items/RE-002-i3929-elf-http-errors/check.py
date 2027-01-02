"""RE-002 #3929. Match unplaced http ThinLTO sections to node #115."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from elf_index import sections
from fde_extents import fde_extents

if not __debug__:
    raise RuntimeError("assertions required")

sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == sha
print("node #115", sha)
ends = {f["start"]: f["end"] for f in fde_extents(node)[1]}
secs = {s["name"]: s for s in sections(node)}
DR = ".data.rel.ro"


def read(name, addr, size):
    s = secs[name]
    offset = addr - s["address"]
    assert 0 <= offset <= s["size"] - size
    i = s["offset"] + offset
    return node[i:i+size]


dyn = secs[".rela.dyn"]
entries = list(struct.iter_unpack("<QQq", read(".rela.dyn", dyn["address"], dyn["size"])))
ptr = {s: a for s, k, a in entries if k == 8}

# Resolve inter-CGU definitions by exact mangled name. Keep object-local
# section indices distinct even when multiple names or functions coincide.
sec = {}
symbols = {}
definitions = {}
fix = defaultdict(list)
root = Path(sys.argv[1])
fork_obj, = sorted(root.glob("forks.fork_probe.*.o"))
for unit, path in enumerate(sorted(root.glob("probe.http-*.o")) + [fork_obj]):
    data = path.read_bytes()
    print("object", unit, sha256(data).hexdigest())
    obj = ELFFile(BytesIO(data))
    assert obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64"
    for idx, s in enumerate(obj.iter_sections()):
        sec[unit, idx] = s
    symbols[unit] = list(obj.get_section_by_name(".symtab").iter_symbols())
    for sym in symbols[unit]:
        if sym["st_info"]["bind"] == "STB_GLOBAL" and isinstance(sym["st_shndx"], int):
            assert sym.name not in definitions
            definitions[sym.name] = unit, sym

for (unit, _), s in sec.items():
    if s["sh_type"] != "SHT_RELA":
        continue
    for f in s.iter_relocations():
        sym = symbols[unit][f["r_info_sym"]]
        u = unit
        if sym["st_shndx"] == "SHN_UNDEF":
            u, sym = definitions.get(sym.name, (unit, sym))
        dest = (u, sym["st_shndx"]) if isinstance(sym["st_shndx"], int) else sym.name
        fix[unit, s["sh_info"]].append((f["r_offset"], f["r_info_type"], dest,
                                        sym["st_value"] + f["r_addend"]))


def find(prefix, pattern):
    idx, = [i for i, s in sec.items() if s.name.startswith(prefix) and pattern in s.name]
    return idx


switch = find(DR + "..Lswitch.table.", "http..error..Error")
storage = {}
methods = {}
literals = set()


def table(key, va, offsets):
    data = sec[key].data()
    assert sec[key].name.startswith(DR + ".")
    assert data == read(DR, va, len(data))
    edges = {i: (dest, add) for i, kind, dest, add in fix[key] if kind == 1}
    assert len(edges) == len(fix[key]) and sorted(edges) == list(offsets)
    assert sorted((s-va, k) for s, k, _ in entries if va <= s < va+len(data)) == [
        (i, 8) for i in sorted(edges)]
    if va not in storage:
        print("data", hex(va), key, data.hex(), "edges", *(f"{i}:{hex(ptr[va+i])}" for i in edges))
    assert storage.setdefault(va, (key, len(data), len(edges))) == (key, len(data), len(edges))
    return {i: (dest, add, ptr[va+i]) for i, (dest, add) in edges.items()}


def code(key, va):
    src = sec[key].data()
    assert sec[key].name.startswith(".text.")
    raw = read(".text", va, ends[va]-va)
    assert len(raw) == len(src), (sec[key].name, hex(va), len(src), len(raw))
    mask = set()
    edges = []
    for i, kind, dest, add in fix[key]:
        assert kind in (2, 4, 9) and 0 <= i <= len(src)-4
        assert not mask.intersection(range(i, i+4))
        mask.update(range(i, i+4))
        addr = va+i+4+struct.unpack_from("<i", raw, i)[0]
        edges.append((i, kind, dest, add+4, addr))
    assert all(a == b or i in mask for i, (a, b) in enumerate(zip(src, raw))), hex(va)
    stats = (len(src), sum(a == b for a, b in zip(src, raw)), len(mask))
    if va not in methods:
        print("code", hex(va), key, *stats, sec[key].name, src.hex(), raw.hex())
        for i, kind, dest, pos, addr in edges:
            print("field", i, kind, dest, pos-4, hex(addr))
        methods[va] = stats
    else:
        assert methods[va] == stats
    return edges


def literal(key, pos, va, size):
    data = sec[key].data()[pos:pos+size]
    assert pos >= 0 and len(data) == size and data == read(".rodata", va, size)
    literals.update(range(va, va+size))
    print("literal", hex(va), data)


def strings(edges):
    (_, k, lengths, a, x), (_, l, refs, b, y) = edges[:2]
    assert (k, l, a, b) == (2, 2, 0, 0)
    data = sec[lengths].data()
    assert len(data) == sec[refs]["sh_size"] == 88 and data == read(".rodata", x, 88)
    print("lengths", hex(x), data.hex())
    for i, (key, pos, va) in table(refs, y, range(0, 88, 8)).items():
        literal(key, pos, va, struct.unpack_from("<Q", data, i)[0])


def relro(addr):
    s = secs[DR]
    return s["address"] <= addr < s["address"] + s["size"]


def lookup(base):
    assert sec[switch]["sh_size"] == 56
    assert all(relro(ptr[base+i]) for i in range(0, 56, 8))
    rows = table(switch, base, range(0, 56, 8))
    assert all(pos == 0 and read(DR, va, 24) == sec[d].data()[:24]
               for d, pos, va in rows.values())
    return rows


roots = (0x640e2c8, 0x643bab8, 0x6453b60)
rows = lookup(roots[0])
assert all(lookup(base) == rows for base in roots[1:])
assert len({va for _, _, va in rows.values()}) == 7
for name, start, base in [("6source", 0x1734730, roots[0]), ("6source", 0x2785cf0, roots[1]),
                          ("6source", 0x2e505c0, roots[2]), ("Display", 0x2e505e0, roots[2]),
                          ("Debug", 0x2e50480, roots[2])]:
    key, = [i for i, s in sec.items() if s.name.startswith(".text.") and
            "http..error..Error$" in s.name and name in s.name]
    edges = code(key, start)
    assert [(k, pos, addr) for _, k, dest, pos, addr in edges if dest == switch] == [(2, 0, base)]

    if name == "Debug":
        literal(edges[0][2], edges[0][3], edges[0][4], 11)
        calls = [(d, a) for _, kind, d, _, a in edges if kind == 4]
        assert len(calls) == 2 and calls[0] == calls[1]
        assert not code(*calls[0])

for off, (key, _, va) in rows.items():
    assert sec[key]["sh_size"] == 88 and sec[key].data()[:8] == bytes(8)
    slots = table(key, va, range(24, 88, 8))
    assert all(pos == 0 for _, pos, _ in slots.values())
    up, _, target = slots[40]
    assert sec[up]["sh_size"] == 32 and sec[up].data()[:24] == sec[key].data()[:24]
    assert table(up, target, [24])[24] == slots[32]
    for i, (fn, _, addr) in slots.items():
        if i == 40:
            continue
        edges = code(fn, addr)
        if i in (24, 32, 64):
            if off in (16, 24) and i == 32:
                strings(edges)
                assert edges[-1][4] == 0x64df720 and ptr[0x64df720] in ends
                continue
            j, k, dest, pos, x = edges[0]
            assert k == 2 and sec[fn].data()[j+4] == 0xba
            literal(dest, pos, x, struct.unpack_from("<I", sec[fn].data(), j+5)[0])
            if i == 24 and off in (16, 24):
                calls = [(d, a) for _, kind, d, _, a in edges if kind == 4]
                assert len(calls) == 2 and calls[0] == calls[1]
                helper, h = calls[0]
                inner = code(helper, h)
                if off == 24:
                    assert inner[2][1:] == inner[5][1:] and inner[3][1:] == inner[6][1:]
                    inner = inner[2:4]
                strings(inner)
        elif i == 56:
            (_, k, dest, pos, x), = edges
            original = read(".rodata", x, 16)
            built = sec[dest].data()[pos:pos+16]
            print("TypeId", hex(x), original.hex(), built.hex())
            assert k == 2 and len(built) == 16 and original != built

# Count each target extent once. Record all copies of the same switch
# but do not turn shared objects or placed operands into registry credit.
for a, b in zip(sorted(storage), sorted(storage)[1:]):
    assert a + storage[a][1] <= b
assert len(storage) == 19 and len(methods) == 39
print("HTTP RELRO objects bytes RELATIVE", len(storage),
      sum(n for _, n, _ in storage.values()), sum(n for _, _, n in storage.values()))
print("HTTP string union", len(literals))
print("HTTP FDEs bytes raw_equal masked raw_identical", len(methods),
      *(sum(col) for col in zip(*methods.values())), sum(n == raw for n, raw, _ in methods.values()))

# Extend the observed upcast relation to the RR04 denominator. These are
# structural inferences only. Compare common shims to emitted http sections.
ext = {s for s, k, a in entries if k & 0xffffffff == 1}
rr = {s: a for s, a in ptr.items() if relro(s) and relro(a) and a not in ext and
      a-8 not in ext and (ptr.get(a) in ends or ptr.get(a+24) in ends)}
assert len(rr) == 776
assert sum(s-a == 72 for s, a in rr.items()) == 168
http_edges = {s for s in rr if s in {x+i for x in roots for i in rows}}
assert len(http_edges) == 21
sample = rows[0][0]
prototype = {i: sec[d].data() for i, _, d, _ in fix[sample]}
assert len(prototype[56]) == 14 and len(prototype[64]) == 13
assert {i: [(off, k) for off, k, _, _ in fix[d]] for i, _, d, _ in fix[sample]
        if i in (56, 64, 80)} == {56: [(6, 2)], 64: [(3, 2)], 80: []}


def body(x):
    return read(".text", x, ends[x]-x)


def matches(raw, ref, off):
    return raw[:off] == ref[:off] and raw[off+4:] == ref[off+4:] and len(raw) == len(ref)


def rip(raw, x, i):
    return x+i+4+struct.unpack_from("<i", raw, i)[0]


def shape(a, data, links):
    assert links[72] == a and links[24] == links[64]
    assert data[:24] == data[32:56] and links.get(0) == links.get(32)
    size, align = struct.unpack_from("<QQ", data, 8)
    assert align in (1, 4, 8) and size % align == 0
    fields = {24, 56, 64, 72, 80, 88, 96, 104, 112}
    assert links.keys() == fields | ({0, 32} if 0 in links else set())
    assert all(data[i:i+8] == bytes(8) and (i == 72 or x in ends) for i, x in links.items())
    x = links[88]
    assert matches(body(x), prototype[56], 6) and body(links[112]) == prototype[80]
    return rip(body(x), x, 6)


desc = ptr[rows[0][2]+64]
message = read(".rodata", rip(body(desc), desc, 3), 40)
groups = Counter()
layouts = {}
records = {}
default = 0
print("DisplayVA raw120 RELATIVE_addends_in_order TypeIdVA TypeId default_description")
for slot, a in sorted(rr.items()):
    if slot-a != 72:
        continue
    data = read(DR, a, 120)
    links = {i: ptr[a+i] for i in range(0, 120, 8) if a+i in ptr}
    if 112 not in links:
        print("excluded", hex(a), "missing final method")
        continue
    pool = shape(a, data, links)
    token = read(".rodata", pool, 16)
    layout = data[8:24], 0 in links
    assert layouts.setdefault(token, layout) == layout
    groups[token] += 1
    x = links[96]
    standard = matches(body(x), prototype[64], 3) and read(".rodata", rip(body(x), x, 3), 40) == message
    default += standard
    print(hex(a), data.hex(), *(f"{i}:{hex(t)}" for i, t in links.items()),
          hex(pool), token.hex(), int(standard))
    records[a] = (data, links)
assert all(a+120 <= b for a, b in zip(sorted(records), sorted(records)[1:]))
assert {va-32 for _, _, va in rows.values()} <= records.keys()
assert len(records) == 166 and len(groups) == 76 and default == 163
print("Error pairs distinct_TypeIds default_description RELATIVE", len(records), len(groups),
      default, sum(len(links) for _, links in records.values()))
covered = http_edges | {a+72 for a in records}
print("RR04 distinct HTTP switch + Error upcast edges", len(covered))
ds = secs[".data"]
tracing = {s+8 for s, a in ptr.items() if relro(s) and
           ds["address"] <= a < ds["address"] + ds["size"]}
assert len(tracing) == 571 and tracing <= rr.keys() and not tracing & covered
remaining = rr.keys() - tracing - covered
assert len(remaining) == 18 and sum(s-rr[s] == 136 for s in remaining) == 8
print("outside both families", *(f"{s:x}->{rr[s]:x}" for s in sorted(remaining)))

# A real, same-sized wrong vtable must fail even if both point at ZSTs.
def reject(fn, *args):
    try:
        fn(*args)
    except AssertionError:
        return
    raise AssertionError("accepted corrupted input")


a = rows[0][2]-32
data, links = records[a]
reject(shape, a, data, links | {72: rows[8][2]-32})
reject(shape, a, data, links | {64: links[56]})
reject(shape, a, data[:8]+b"\x01"+data[9:], links)
reject(shape, a, data, links | {88: links[112]})
reject(lookup, roots[1]+8)
assert not matches(prototype[56][:-1], prototype[56], 6)
print("controls pass: upcast, Display, size, TypeId method, shifted table, truncated body")

# The two missing +112 slots are both outside their actual 64-byte
# Hardfork tables. Trace upcasts, clone results and name selectors.
value, = [d for _, _, d, _ in fix[find(".text.borrow", "borrow")]]
by_ref, = [d for _, k, d, _ in fix[dict((i, d) for i, _, d, _ in fix[value])[56]] if k == 2]
assert value != by_ref
prior = set(methods)
old = set(storage)
old_literals = set(literals)
for key, va in [(value, 0x64be970), (by_ref, 0x64be690)]:
    assert sec[key]["sh_size"] == 64 and va+40 in remaining and rr[va+40] == va-32
    slots = table(key, va, range(24, 64, 8))
    assert all(pos == 0 for _, pos, _ in slots.values())
    up, _, x = slots[40]
    assert sec[up]["sh_size"] == 32 and sec[up].data()[:24] == sec[key].data()[:24]
    assert table(up, x, [24])[24] == slots[32]
    for i, (fn, _, addr) in slots.items():
        if i == 40:
            continue
        edges = code(fn, addr)
        if i == 24:
            (_, kind, idx, pos, pool), = edges
            token = read(".rodata", pool, 16)
            built = sec[idx].data()[pos:pos+16]
            assert kind == 2 and len(built) == 16 and token != built
            print("fork TypeId", hex(pool), token.hex(), built.hex())
        elif i in (32, 56):
            got = [(d, a, ptr[a]) for _, k, d, _, a in edges if k == 9]
            assert got[0] == ("malloc", 0x64df480, 0x6355830)
            assert "handle_alloc_error" in got[1][0] and got[1][1:] == (0x64df490, 0x141e251)
            other = [(d, p, a) for _, k, d, p, a in edges if k != 9]
            assert other == ([(by_ref, 0, 0x64be690)] if i == 56 else [])
        else:
            assert i == 48
            (_, k, lengths, p, a), (_, l, refs, q, b) = edges
            assert (k, l, p, q) == (2, 2, 0, 0)
            data = sec[lengths].data()
            assert len(data) == sec[refs]["sh_size"] == 200
            assert data == read(".rodata", a, 200)
            print("fork lengths", hex(a), data.hex())
            for j, (dest, pos, target) in table(refs, b, range(0, 200, 8)).items():
                literal(dest, pos, target, struct.unpack_from("<Q", data, j)[0])
assert read(".text", 0x2a21356, 5).hex() == "41ff542420"
assert read(".text", 0x2692282, 3).hex() == "ff5130"
call = read(".text", 0x2a2136b, 5)
assert call[0] == 0xe8 and rip(call, 0x2a2136b, 1) == 0x2692260
print("clone +32 at 0x2a21356, lookup", call.hex(), "name +48 at 0x2692282")
for key, va in [(value, 0x64be690), (by_ref, 0x64be970)]:
    reject(table, key, va, range(24, 64, 8))
new = storage.keys() - old
print("fork RELRO bytes RELATIVE string_union", sum(storage[x][1] for x in new),
      sum(storage[x][2] for x in new), len(literals - old_literals))
extra = methods.keys() - prior
print("fork FDEs bytes raw_equal masked", len(extra),
      *(sum(col) for col in zip(*(methods[x] for x in extra))))
