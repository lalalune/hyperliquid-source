"""Bind the two ActionDelayer object paths to the array readers in #115."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-delayed-actions-object-"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / "research/work-items" / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


s = load("sets", "RE-001-foundation-user-sets/census.py")
v = s.v
VA, JSON = 0x27ba880, 0x2789770
CASES = [VA, JSON]
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
       0x64e64f8: 0x43bbc60, 0x64df4c0: 0x1680cab, 0x64df520: 0x1681da0}
DATA = {0x459f78: b"Time", 0x5f7454: b"duplicate key"}
EDGES = [
    0x64df480, 0x459f78, 0x17db330, 0x1b447c0, 0x64e64f8, 0x2d9e630, 0x22f9b80,
    0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df498, 0x2774f80, 0x64df4c0, 0x22f9b80,
    0x64df4a0, 0x63f0a50, 0x64df4c0, 0x2777430, 0x63f0a50, 0x64df4c0
]
JSON_EDGES = [
    0x1db9350, 0x269ee40, 0x1e3d700, 0x64e64f8, 0x1d75420, 0x2d9e630, 0x22f9b80,
    0x64df4a0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x2774f80,
    0x64df4c0, 0x2777430, 0x64df4c0, 0x22f9b80, 0x63f0a50, 0x64df4a0, 0x63f0a50,
    0x64df4c0
]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (a, r) in enumerate(zip(CASES, records, strict=True)):
        size, text = [(875, "MessagePack"), (923, "JSON")][i]
        if not ((r["start"], r["end"]) == (a, a+size)):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"SmallMap::visit_map, Time to Vec<DelayedAction> {text} ({a:#x})",
            component="foundation", target="node115", target_body_sha256=r["target_body_sha256"],
            evidence=info, source=dict(path=body, encoding="binary", offset=r["source_offset"], length=size,
                                       body_sha256=r["source_body_sha256"]),
            source_kind="Rust SmallMap with fam_a_decode, rustc 1.95.0 ThinLTO",
            boundary_basis="Full #115 .text FDE, object and array dispatch checked, CFI and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def units(path, n):
    files = sorted(Path(path).glob("map_rows_bin-*.map_rows-*.rcgu.o.rcgu.o"))
    if not (len(files) == n):
        raise AssertionError()
    return files


def select(objects, codec):
    result, = [(o, f) for o in objects for f in o.funcs if all(
        key in f[0] for key in ("MapVisitor", "visit_map", "DelayedAction", "4Time", codec, "MapAccess"))]
    return result


def main(first, second, control):
    if not (__debug__):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, v.elftools.__version__, sys.version.split()[0])
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        slot = 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2)
        r, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == slot]
        if not (r["r_info_type"] == 7 and r["r_addend"] == 0):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"):
            raise AssertionError()
    for a, at, dest in [
        (0x1bdd100, 0x1bdd2e2, 0x18f38a0), (0x1bdd100, 0x1bdd485, 0x18f38a0),
        (0x1f42c60, 0x1f434b9, 0x2d89740), (0x1f42c60, 0x1f435fd, 0x2d89740),
        (0x18f38a0, 0x18f39d5, VA), (0x2d89740, 0x2d89975, JSON),
        (0x18f38a0, 0x18f3a83, 0x27e81f0), (0x2d89740, 0x2d89831, 0x2806dd0),
        (0x27e81f0, 0x27e82c0, 0x1c09020), (0x2806dd0, 0x2806e6e, 0x1de2800),
        (0x1c09020, 0x1c09208, EDGES[3]), (0x1de2800, 0x1de29fd, JSON_EDGES[2]),
        (0x1b447c0, 0x1b44977, 0x2684690), (0x2684690, 0x268474e, 0x18edd30),
        (0x1e3d700, 0x1e3d7c2, 0x2675fd0), (0x2675fd0, 0x2676091, 0x1f5ab90),
        (0x27e81f0, 0x27e8377, EDGES[5]), (0x2806dd0, 0x2806f5d, JSON_EDGES[5]),
        (0x27e81f0, 0x27e83fd, EDGES[6]), (0x2806dd0, 0x2806f0d, JSON_EDGES[6]),
        (0x27e81f0, 0x27e845b, 0x2774f80), (0x2806dd0, 0x2806fbb, 0x2774f80),
        (0x27e81f0, 0x27e84b8, 0x2777430), (0x2806dd0, 0x2807018, 0x2777430),
    ]:
        raw = t.read(at, 5)
        if not (a <= at <= frames[a]["end"]-5 and raw[0] == 0xe8):
            raise AssertionError()
        if not (at+5+v.i32(raw, 1) == dest):
            raise AssertionError()
        print("call", hex(a), hex(at), raw.hex(), hex(dest))
    for site, addr, label in [
        (0x1f43c0b, 0x64204d8, b"struct ActionDelayer with 6 elements"),
        (0x1bde0c9, 0x641d3b0, b"struct ActionDelayer with 6 elements"),
        (0x1f5b90b, 0x64204e8, b"struct DelayedAction with 6 elements"),
        (0x18ef0f3, 0x641d3c0, b"struct DelayedAction with 6 elements"),
        (0x1f42f99, 0x5d305c, b"delayed_actions"), (0x1bddd75, 0x5c99d2, b"delayed_actions"),
    ]:
        if not (site+7+v.i32(t.read(site, 7), 3) == addr):
            raise AssertionError()
        if not (t.read(t.rel.get(addr, addr), len(label)) == label):
            raise AssertionError()
        print("label", hex(site), hex(addr), label)
    for addr in (0x2676030, 0x22f9bc3, 0x22f9c23):
        if not (t.read(addr+3, 4) == struct.pack("<I", 328)):
            raise AssertionError()
        print("stride", hex(addr), 328)
    files = units(first, 8)
    for p, q in zip(files, units(second, 8), strict=True):
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("identical", p.name, v.sha(p.read_bytes()))
    objects = list(map(v.state.Obj, files))
    value_reader(t, frames, objects)
    controls = list(map(v.state.Obj, units(control, 4)))
    body, records = b"", []
    for a, codec, edges, size, miss in [
        (VA, "rmp_serde", EDGES, 875, 816),
        (JSON, "serde_json", JSON_EDGES, 923, 842),
    ]:
        obj, fn = select(objects, codec)
        _, neg = select(controls, codec)
        if not (len(neg[1]) == miss and len(fn[1]) == size):
            raise AssertionError()
        print("four units rejected", codec, miss, v.sha(neg[1]))
        if not (frames[a]["end"] == t.fde[a] == a+size):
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
        controls_for(t, a, fn, edges)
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


def value_reader(t, frames, objects):
    """Bind both switch tables of the MessagePack Vec<DelayedAction> reader."""
    a, n = 0x1b447c0, 1902
    (obj, fn), = [(o, f) for o in objects for f in o.funcs
                  if all(key in f[0] for key in ("any_inner", "VecVisitor", "DelayedAction", "ReadRefReader"))]
    target, body = t.read(a, n), fn[1]
    if not (len(body) == n and t.fde[a] == frames[a]["end"] == a+n):
        raise AssertionError()
    rel = s.fields(fn)
    result = v.compare(body, target, rel)
    if not (result["relocation_qualified"] and not v.state.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    print("Vec reader", hex(a), fn[0], v.sha(body), v.sha(target), result)
    v.unwind(obj, fn, t, frames[a])
    want = [
        0x577f80, 0x64e4218, 0x578304, 0x2657d90, 0x18a7270, 0x2684690, 0x18a7270,
        0x641ccb0, 0x641ccb0, 0x268a900, 0x2642060, 0x64dfca8, 0x263b650, 0x26633d0,
        0x263b650, 0x189f500, 0x641f9f8, 0x64df520, 0x641f9b0, 0x64df848, 0x641f9f8,
        0x64df848, 0x641f9c8, 0x64df848, 0x641f9c8, 0x64df520, 0x641f9e0, 0x64df848,
        0x641f9b0, 0x64df520, 0x18835a0, 0x18835a0, 0x18a7270, 0x18835a0, 0x63f0a50, 0x64df4c0,
    ]
    if not (s.destinations(target, a, fn) == want):
        raise AssertionError()
    slots = {**GOT, 0x64e4218: 0x346da40, 0x64dfca8: 0x16815e0, 0x64df848: 0x1681e40}
    for (x, k, sym, add), dest in zip(fn[2], want, strict=True):
        print("value", hex(x), k, add, hex(dest), s.label(obj, sym))
        if not (add == (896 if x == 0xc8 else -4)):
            raise AssertionError()
        if k == 9:
            if not (t.rel[dest] == slots[dest] and slots[dest] in frames):
                raise AssertionError()
        elif k == 4:
            if not (dest in frames or dest == 0x63f0a50):
                raise AssertionError()
        elif x in (0x86, 0xc8):
            j = sym["st_shndx"]
            if not (k == 2 and len(obj.bytes(j)) == 972 and len(obj.relocs[j]) == 243):
                raise AssertionError()
            offsets = []
            for i in range(225 if x == 0x86 else 18):
                kind, link, value = obj.relocs[j][add+4+4*i]
                if not (kind == 2 and link["st_shndx"] == fn[3]):
                    raise AssertionError()
                offset = value-4*i
                if not (0 <= offset < n and offset == v.i32(t.read(dest+4*i, 4), 0)+dest-a):
                    raise AssertionError()
                offsets.append(offset)
            print("jump offsets", hex(dest), offsets)
        else:
            j, off, _ = obj.referent(sym, 0)
            if not (k == 2 and off == 0):
                raise AssertionError()
            (at, (kind, link, value)), = obj.relocs[j].items()
            if not ((at, kind, value) == (0, 1, 0)):
                raise AssertionError()
            ix, pos, _ = obj.referent(link, value)
            _, size, line, col = struct.unpack("<QQII", obj.bytes(j))
            source = obj.bytes(ix)[pos:pos+size]
            if dest == 0x641ccb0:
                if not (obj.bytes(j) == t.read(dest, 24)):
                    raise AssertionError()
                if not (source == t.read(t.rel[dest], size) == b"failed to fill whole buffer"):
                    raise AssertionError()
            else:
                if not (t.read(dest, 24) == struct.pack("<QQII", 0, 61, line, col)):
                    raise AssertionError()
                if not (source.endswith(b"rmp-serde-1.3.0/src/decode.rs")):
                    raise AssertionError()
                if not (t.read(t.rel[dest], 61).endswith(b"rmp-serde/src/decode.rs")):
                    raise AssertionError()
                print("different paths, matching decode.rs", line, col)
    same = sorted(p for p in t.bylen[n] if v.compare(body, t.read(p, n), rel)["relocation_qualified"])
    if not (len(same) == 30):
        raise AssertionError()
    if not ([p for p in same if s.destinations(t.read(p, n), p, fn) == want] == [a]):
        raise AssertionError()
    print("mask peers", [hex(p) for p in same], "only", hex(a), "passes all operands")


def dependencies(t, frames, objects, obj, fn, edges):
    refs, helpers, bindings = [], {}, {}
    for (x, k, sym, add), dest in zip(fn[2], edges, strict=True):
        if not (k in (2, 4, 9) and add == -4):
            raise AssertionError()
        name = s.label(obj, sym)
        if not (bindings.setdefault(name, dest) == dest):
            raise AssertionError()
        resolved = dest
        if k == 9:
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
                j, off, _ = unit.referent(loc, 0)
                zero, size, line, col = struct.unpack("<QQII", unit.bytes(j))
                if not ((off, zero, line, col) == (0, 0, 570, 9)):
                    raise AssertionError()
                if not (t.read(dest, 24) == struct.pack("<QQII", 0, 60, line, col)):
                    raise AssertionError()
                (at, (kind, path, add)), = unit.relocs[j].items()
                if not ((at, kind, add) == (0, 1, 0)):
                    raise AssertionError()
                index, start, _ = unit.referent(path, add)
                source = unit.bytes(index)[start:start+size]
                target = t.read(t.rel[dest], 60)
                if not (source.endswith(b"serde_json-1.0.152/src/read.rs")):
                    raise AssertionError()
                if not (target.endswith(b"serde_json/src/read.rs") and source != target):
                    raise AssertionError()
                print("different paths, matching read.rs", line, col)
            else:
                j, off, _ = unit.referent(loc, 0)
                b = DATA[dest]
                if not (unit.bytes(j)[off:off+len(b)] == b == t.read(dest, len(b))):
                    raise AssertionError()
                print("literal", hex(dest), b)
        elif name not in helpers:
            (j, f), = [(j, f) for j, o in enumerate(objects) if o is obj or sym["st_shndx"] == "SHN_UNDEF"
                       for f in o.funcs if f[0] == name.removeprefix(".text.").removeprefix("unlikely.")]
            n = frames[dest]["end"]-dest
            ok = n == len(f[1]) and v.compare(f[1], t.read(dest, n), s.fields(f))["relocation_qualified"]
            if not (ok == (dest in {0x1b447c0, 0x18bdb30, 0x2777430, 0x1db9350})):
                raise AssertionError()
            helpers[name] = [j, len(f[1]), n, ok]
            print("child", hex(dest), helpers[name], v.sha(f[1]))
        print(hex(x), k, add, hex(dest), hex(resolved), name)
        refs.append(dict(symbol=name, destination=dest, resolved=resolved))
    return refs, helpers


def controls_for(t, a, fn, edges):
    body, rel = fn[1], s.fields(fn)
    size = len(body)
    target = t.read(a, size)
    spans = list(zip([0]+[r["offset"]+4 for r in rel], [r["offset"] for r in rel]+[size]))

    def layout(b):
        return len(b) == size and all(b[i:j] == body[i:j] for i, j in spans)

    def matches(b, base=a):
        return layout(b) and s.destinations(b, base, fn) == edges

    if not ([p for p in t.bylen[size] if layout(t.read(p, size))] == [a]):
        raise AssertionError()
    for d, alt in [(0x22f9b80, 0x2774f80), (0x2774f80, 0x22f9b80)]:
        x = rel[edges.index(d)]["offset"]
        bad = bytearray(target)
        struct.pack_into("<i", bad, x, alt-a-x-4)
        if not (layout(bad) and not matches(bad)):
            raise AssertionError()
        print("tuple drop swap rejected", hex(x), hex(d), hex(alt))
    if not (matches(target) and not any(matches(b) for b in (target[:-1], target+b"\0", t.read(a+1, size), t.read(a-1, size)))):
        raise AssertionError()
    for i in range(size*8):
        bad = bytearray(target)
        bad[i//8] ^= 1 << (i%8)
        if not (not matches(bad)):
            raise AssertionError()
    print("rejected", size*8, "bit flips, shifts and length +/-1")


if __name__ == "__main__":
    main(*sys.argv[1:4])
