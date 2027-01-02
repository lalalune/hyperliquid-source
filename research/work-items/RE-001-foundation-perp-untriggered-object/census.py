"""Compare Oid -> UntriggeredOrder, separating the two #115 market paths."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-perp-untriggered-object-"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s = load("sets", "RE-001-foundation-user-sets/census.py")
v = s.v
VA, OTHER = 0x27b3360, 0x27ac270
JSON = 0x27a1370
CASES = [VA, JSON]
EDGES = [0x64df480, 0x64df508, 0x5ed6d3, 0x17c0c10, 0x4530a0, 0x642ef40, 0x17ba230,
         0x64df508, 0x64e67c0, 0x2d9de90, 0x64df4a0, 0x64df4a0, 0x5f7454, 0x18bdb30,
         0x64df498, 0x27838c0, 0x2778ed0, 0x63f0a50, 0x2778ed0, 0x63f0a50]
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
       0x64e67c0: 0x43bc130, 0x64e6890: 0x43bc130, 0x64df520: 0x1681da0}
ALTERNATE = {6: 0x17b7a90, 8: 0x64e6890, 9: 0x2d9e0c0}
DATA = {0x5ed6d3: b"Oid", 0x4530a0: b"UntriggeredOrder", 0x5f7454: b"duplicate key"}


JSON_EDGES = [0x64df508, 0x1db9350, 0x1dbe580, 0x23fc1a0, 0x64e67c0, 0x1d75420, 0x64df4a0,
              0x64df4a0, 0x2d9de90, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520,
              0x27838c0, 0x2778ed0, 0x63f0a50, 0x2778ed0, 0x63f0a50]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (a, r) in enumerate(zip(CASES, records, strict=True)):
        size, text = [(1094, "MessagePack"), (875, "JSON")][i]
        if not ((r["start"], r["end"]) == (a, a+size)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"SmallMap::visit_map, Perp Oid to UntriggeredOrder {text} ({a:#x})",
            component="foundation", target="node115", target_body_sha256=r["target_body_sha256"],
            evidence=info, source=dict(path=body, encoding="binary", offset=r["source_offset"], length=size,
                                       body_sha256=r["source_body_sha256"]),
            source_kind="Rust SmallMap with order tuple decoder, rustc 1.95.0 ThinLTO",
            boundary_basis="Full #115 .text FDE, market dispatch checked, CFI and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def data(t, obj, sym, dest):
    j, off, size = obj.referent(sym, 0)
    if dest in DATA:
        literal = DATA[dest]
        if not (obj.bytes(j)[off:off+len(literal)] == literal == t.read(dest, len(literal))):
            raise AssertionError()
        print("literal", hex(dest), literal)
        return
    if not (dest == 0x642ef40 and off == 0 and size == 32):
        raise AssertionError()
    if not (obj.bytes(j) == t.read(dest, 32)):
        raise AssertionError()
    if not (sorted(obj.relocs[j]) == [0, 16]):
        raise AssertionError()
    for p, name in [(0, b"s"), (16, b"t")]:
        kind, link, add = obj.relocs[j][p]
        key, pos, _ = obj.referent(link, add)
        if not (kind == 1 and t.read(dest+p+8, 8) == struct.pack("<Q", 1)):
            raise AssertionError()
        if not (obj.bytes(key)[pos:pos+1] == name == t.read(t.rel[dest+p], 1)):
            raise AssertionError()
        print("variant", hex(dest+p), hex(t.rel[dest+p]), name)


def units(path, n):
    files = sorted(Path(path).glob("map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o"))
    if not (len(files) == n):
        raise AssertionError()
    return files


def select(objects, codec):
    result, = [(o, f) for o in objects for f in o.funcs if all(
        key in f[0] for key in ("MapVisitor", "visit_map", "UntriggeredOrder", "PerpMarket", codec, "MapAccess"))]
    return result


def main(first, second, control):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    spot = load("markets", "RE-001-node115-spot-orders-27f5810/compare.py")
    spot.imports(t)
    spot.paths(t)
    for a, at, dest in [
        (0x2d59440, 0x2d59675, JSON), (0x2d8d6c0, 0x2d8d8f5, 0x27b8c60),
        (0x27d4000, 0x27d4087, 0x1dd1840), (0x1dd1840, 0x1dd19e4, JSON_EDGES[3]),
        (0x18ed510, 0x18ed645, VA), (0x18ed510, 0x18ed6f3, 0x27ffea0),
        (0x27ffea0, 0x27fff75, 0x19f7790), (0x19f7790, 0x19f7ef9, EDGES[6]),
        (0x27ffea0, 0x2800095, EDGES[9]), (0x197ea70, 0x197eba5, OTHER),
        (0x197ea70, 0x197ec53, 0x2822400), (0x2822400, 0x28224d5, 0x1afddf0),
        (0x1afddf0, 0x1afe559, ALTERNATE[6]),
        (0x2822400, 0x28225f5, ALTERNATE[9]),
    ]:
        spot.edge(t, a, at, dest)
        print("call", hex(a), hex(at), t.read(at, 5).hex(), hex(dest))
    files = units(first, 6)
    for p, q in zip(files, units(second, 6), strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", p.name, v.sha(p.read_bytes()))
    objects = list(map(v.state.Obj, files))
    order_core(t, frames, objects, spot)
    controls = list(map(v.state.Obj, units(control, 8)))
    body, records = b"", []
    for a, peer, codec, edges, changes, size, miss in [
        (VA, OTHER, "rmp_serde", EDGES, ALTERNATE, 1094, 1088),
        (JSON, 0x27b8c60, "serde_json", JSON_EDGES, {3: 0x23fc6e0, 4: 0x64e6890, 8: 0x2d9e0c0}, 875, 862),
    ]:
        obj, fn = select(objects, codec)
        _, neg = select(controls, codec)
        if not (len(neg[1]) == miss and len(fn[1]) == size):
            raise AssertionError()
        print("eight units rejected", codec, miss, v.sha(neg[1]))
        if not (frames[a]["end"] == t.fde[a] == a+size and frames[peer]["end"] == peer+size):
            raise AssertionError()
        target = t.read(a, size)
        rel = s.fields(fn)
        stats = v.compare(fn[1], target, rel)
        if not (stats["relocation_qualified"] and s.destinations(target, a, fn) == edges):
            raise AssertionError()
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError()
        print(hex(a), fn[0], counts, stats)
        cfi, lsda = v.unwind(obj, fn, t, frames[a])
        refs, helpers = dependencies(t, frames, objects, obj, fn, edges)
        controls_for(t, a, peer, fn, edges, changes)
        records.append(dict(start=a, end=a+size, frame=frames[a], symbol=fn[0], comparison=stats,
                            cfi=cfi, lsda=lsda, source_offset=len(body), relocations=rel,
                            references=refs, helpers=helpers, source_body_sha256=v.sha(fn[1]),
                            target_body_sha256=v.sha(target)))
        body += fn[1]
    doc = dict(target_sha256=v.SHA, records=records)
    for name, b in [("census.json", (json.dumps(doc, indent=2)+"\n").encode()), ("bodies.bin", body)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


def dependencies(t, frames, objects, obj, fn, edges):
    refs, helpers, bindings = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], edges, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        if not (bindings.setdefault(name, dest) == dest):
            raise AssertionError()
        resolved = dest
        if dest == 0x64df508:
            if not (name == "memcpy" and k == 9):
                raise AssertionError()
            resolved = name
        elif k == 9:
            resolved = t.rel[dest]
            if not (resolved == GOT[dest] and resolved in frames):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        elif k == 2:
            unit, loc = obj, sym
            if obj.referent(sym, 0) is None:
                (unit, loc), = [(o, r) for o in objects for r in o.st.get_symbol_by_name(name) or []
                                if o.referent(r, 0) is not None]
            if dest == 0x64229e8:
                v.check_data(t, unit, None, loc, dest)
            else:
                data(t, unit, loc, dest)
        elif name not in helpers:
            (j, f), = [(j, f) for j, o in enumerate(objects) if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[dest]["end"]-dest
            ok = n == len(f[1]) and v.compare(f[1], t.read(dest, n), s.fields(f))["relocation_qualified"]
            if not (ok == (n == len(f[1]))):
                raise AssertionError()
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(dest), helpers[name], v.sha(f[1]))
        print(hex(x), k, add, hex(dest), resolved if isinstance(resolved, str) else hex(resolved), name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    return refs, helpers


def controls_for(t, a, peer, fn, edges, changes):
    body, rel = fn[1], s.fields(fn)
    size = len(body)
    target = t.read(a, size)
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

    def layout(b):
        return len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b, base=a):
        return layout(b) and s.destinations(b, base, fn) == edges

    if not (sorted(p for p in t.bylen[size] if layout(t.read(p, size))) == sorted([a, peer])):
        raise AssertionError()
    alt = t.read(peer, size)
    if not (not matches(alt, peer)):
        raise AssertionError()
    if not (s.destinations(alt, peer, fn) == [changes.get(i, e) for i, e in enumerate(edges)]):
        raise AssertionError()
    if not (t.rel[0x64e6890] == t.rel[0x64e67c0] == 0x43bc130):
        raise AssertionError()
    for i, dest in changes.items():
        x = rel[i]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, dest-a-x-4)
        if not (layout(bad) and not matches(bad)):
            raise AssertionError()
        print("spot substitution rejected", hex(x), hex(edges[i]), hex(dest))
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(a+1, size)))):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", size*8, "bit flips, shift and length +/-1")


def order_core(t, frames, objects, spot):
    """Follow both order variants into the common OrderCore field reader."""
    a, other, size = 0x1eb2650, 0x1f268b0, 7590
    for caller, site, dest in [
        (0x23fc1a0, 0x23fc33f, 0x1f07e50), (0x23fc1a0, 0x23fc44c, 0x1ec79d0),
        (0x1f07e50, 0x1f08117, a), (0x1f07e50, 0x1f081eb, a),
        (0x1ec79d0, 0x1ec7d86, a), (0x1ec79d0, 0x1ec8052, a),
        (0x23fc6e0, 0x23fc87f, 0x1f76370), (0x23fc6e0, 0x23fc98c, 0x1ed9550),
        (0x1f76370, 0x1f76637, other), (0x1ed9550, 0x1ed9906, other),
    ]:
        spot.edge(t, caller, site, dest)
        print("OrderCore path", hex(caller), hex(site), hex(dest))
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if all(
        key in f[0] for key in ("OrderCore", "PerpMarket", "StrRead", "deserialize_struct"))]
    body, rel = fn[1], s.fields(fn)
    if not (len(body) == size and len(rel) == 140):
        raise AssertionError()
    if not (frames[a]["end"] == t.fde[a] == a+size and frames[other]["end"] == other+size):
        raise AssertionError()
    target, twin = t.read(a, size), t.read(other, size)
    stats = v.compare(body, target, rel)
    if not (stats["relocation_qualified"] and v.compare(body, twin, rel)["relocation_qualified"]):
        raise AssertionError()
    if not (not v.state.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    cfi, lsda = v.unwind(obj, fn, t, frames[a])
    print("OrderCore", hex(a), fn[0], v.sha(body), v.sha(target), stats)
    changes = {0x1d6: (0x5d0974, 0x5d171c), 0x774: (0x22aba40, 0x22a6f60),
               0x8f2: (0x269c7a0, 0x269c160), 0xa06: (0x22aba40, 0x22a6f60),
               0x158c: (0x1d71700, 0x1d6e080), 0x15ce: (0x6425270, 0x6425ff0)}
    got = {**GOT, 0x64df4c0: 0x1680cab, 0x64df848: 0x1681e40, 0x64e08f8: 0x5c56b60}
    refs = s.destinations(target, a, fn)
    alt = s.destinations(twin, other, fn)
    if not ({r["offset"]: (d, e) for r, d, e in zip(rel, refs, alt, strict=True) if d != e} == changes):
        raise AssertionError()
    for (x, k, sym, add), dest in zip(fn[2], refs, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        print("core operand", hex(x), k, hex(dest), name)
        if dest == 0x64df508:
            if not (k == 9 and name == "memcpy"):
                raise AssertionError()
        elif k == 9:
            if not (t.rel[dest] == got[dest] and got[dest] in frames):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (name == "_Unwind_Resume"):
                raise AssertionError()
        elif dest not in frames:
            if not (k == 2):
                raise AssertionError()
            unit = obj
            if unit.referent(sym, 0) is None:
                (unit, sym), = [(o, r) for o in objects for r in o.st.get_symbol_by_name(name) or []
                                if o.referent(r, 0) is not None]
            j, pos, n = unit.referent(sym, 0)
            raw = unit.bytes(j)
            if dest == 0x5d0974:
                if not (len(raw) == 40 and sorted(unit.relocs[j]) == list(range(0, 40, 4))):
                    raise AssertionError()
                for at, (kind, link, delta) in unit.relocs[j].items():
                    if not (kind == 2 and link["st_shndx"] == fn[3]):
                        raise AssertionError()
                    branch = delta-at
                    if not (0 <= branch < size):
                        raise AssertionError()
                    for base, table in [(a, dest), (other, 0x5d171c)]:
                        if not (table+v.i32(t.read(table, 40), at) == base+branch):
                            raise AssertionError()
                    print("jump", at//4, hex(a+branch), hex(other+branch))
            elif dest == 0x6421e58:
                if not (raw == t.read(dest, 16) == struct.pack("<QQ", 0, 32)):
                    raise AssertionError()
                kind, link, delta = unit.relocs[j][0]
                if not ((kind, delta) == (1, 0)):
                    raise AssertionError()
                if not (unit.bytes(link["st_shndx"]) == t.read(t.rel[dest], 32) == b"struct OrderCore with 9 elements"):
                    raise AssertionError()
            elif dest == 0x6425270:
                if not (raw == t.read(dest, 32) == t.read(0x6425ff0, 32)):
                    raise AssertionError()
                kind, link, delta = unit.relocs[j][24]
                if not ((kind, delta) == (1, 0) and "8Expected3fmt" in link.name):
                    raise AssertionError()
                if not (t.rel[dest+24] == t.rel[0x6425ff0+24] == 0x25eb740):
                    raise AssertionError()
            elif dest in (0x64229e8, 0x6424440, 0x6424458, 0x6420058):
                v.check_data(t, unit, None, sym, dest)
            else:
                text = raw[pos:pos+(n or len(raw))]
                if not (text == t.read(dest, len(text)) and len(text) in (1, 20, 22)):
                    raise AssertionError()
                print("field or format", hex(dest), text)
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

    def valid(b):
        return (len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)
                and s.destinations(b, a, fn) == refs)

    if not (valid(target) and not any(valid(b) for b in (target[:-1], target+b"\0", t.read(a+1, size)))):
        raise AssertionError()
    for x, (_, change) in changes.items():
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, change-a-x-4)
        if not (v.compare(body, bad, rel)["relocation_qualified"] and not valid(bad)):
            raise AssertionError()
    print("OrderCore rejected shift, length +/-1 and six spot redirects")


if __name__ == "__main__":
    main(*sys.argv[1:4])
