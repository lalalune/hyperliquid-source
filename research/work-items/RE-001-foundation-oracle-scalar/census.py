"""Check the oracle scalar map visitors and Serde entry readers, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-oracle-scalar-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x21e6a90: ("Content MessagePack entry", 0x27c1b40, 0x27c1bfb, [
        0x1ff8980, 0x2100f20, 0x21d8eb0, 0x642c0d0, 0x64df520, 0x21d8eb0,
        0x64df4c0, 0x21d8eb0, 0x21d8eb0, 0x63f0a50, 0x64df4c0]),
    0x21e6e40: ("Content JSON entry", 0x27c36e0, 0x27c379b, [
        0x2001d60, 0x21d8eb0, 0x2062270, 0x642c0d0, 0x64df520, 0x21d8eb0,
        0x64df4c0, 0x21d8eb0, 0x21d8eb0, 0x63f0a50, 0x64df4c0]),
    0x27b5240: ("JSON", 0x2d922e0, 0x2d92515, [
        0x1db9350, 0x2831210, 0x1dbe040, 0x64e68f0, 0x64df4a0, 0x64df4a0, 0x2da6f50,
        0x5f7454, 0x2e322d0, 0x64df4a0, 0x277b650, 0x63f0a50, 0x277b650, 0x63f0a50]),
    0x27c1b40: ("Content MessagePack", 0x1fc2ab0, 0x1fc2bfd, [
        0x64df480, 0x64df498, 0x21e6a90, 0x64e68f0, 0x64df4a0, 0x64df4a0, 0x2da6f50,
        0x5f7454, 0x18bdb30, 0x64df4a0, 0x277b650, 0x63f0a50, 0x277b650, 0x63f0a50]),
    0x27c36e0: ("Content JSON", 0x1fdf0c0, 0x1fdf248, [
        0x64df480, 0x64df498, 0x21e6e40, 0x64e68f0, 0x64df4a0, 0x64df4a0, 0x2da6f50,
        0x5f7454, 0x2e322d0, 0x64df4a0, 0x277b650, 0x63f0a50, 0x277b650, 0x63f0a50]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e68f0: 0x43bbe90, 0x64df498: 0x141e264}
TWINS = {0x21e6a90: [0x3b74a40, 0x57b08b0], 0x21e6e40: [0x3b75180]}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = [466, 446, 626, 617, 603][i], PLAN[a][0]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        role = "serde MapDeserializer::next_entry_seed" if a in TWINS else "L1Map MapVisitor::visit_map"
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"{role} {label}, ReferenceOracleScalar to UnvalidatedReferenceOracleConfigChange ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, independent map visitor with layout stand-ins",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
        if a in TWINS:
            windows[-1].update(dependency="vendored-crates", source_kind="serde 1.0.229, rustc 1.95.0 ThinLTO with vote model")
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


maps = importlib.util.spec_from_file_location("maps", ROOT / "research/work-items" / "RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(maps)
maps.loader.exec_module(m)


def trace(t, frames):
    for caller, site, callee in [
        (0x1e11970, 0x1e11d15, 0x2d922e0), (0x1e11970, 0x1e128ad, 0x2d922e0),
        (0x2831210, 0x28312f4, 0x1deb250), (0x1dbe040, 0x1dbe0d1, 0x1ecafc0),
        (0x1a560b0, 0x1a561e5, 0x27bf360), (0x27bf360, 0x27bf58f, 0x2da6f50),
    ]:
        if not (caller <= site <= frames[caller]["end"]-5 and callee in frames):
            raise AssertionError()
        raw = t.read(site, 5)
        if not (raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee):
            raise AssertionError()
        print(hex(caller), hex(site), raw.hex(), hex(callee))

    def lea(site, dest, expected):
        raw = t.read(site, 7)
        if not (raw[:2] == bytes.fromhex("488d") and raw[2] & 0xc7 == 5):
            raise AssertionError()
        if not (site+7+v.i32(raw, 3) == dest):
            raise AssertionError()
        if not (t.read(dest, len(expected)) == expected):
            raise AssertionError()
        print(hex(site), raw.hex(), hex(dest), expected)

    for site in (0x21011a0, 0x20624e5, 0x1ecb594):
        lea(site, 0x6440168, bytes(8))
    for site in (0x210104c, 0x206238a):
        lea(site, 0x642b818, bytes(8))
    if not (t.rel[0x642b818] == 0x5e6c37):
        raise AssertionError()
    desc = b"struct UnvalidatedReferenceOracleConfigChange with 5 elements"
    if not (t.read(0x5e6c37, len(desc)) == desc):
        raise AssertionError()
    lea(0x1deb3bc, 0x643ae70, bytes(8))
    for base, names in [(0x643ae70, [b"usdtUsdcPx", b"nativePx"]), (0x6440168, [b"m", b"n", b"r", b"k", b"c"])]:
        for i, key in enumerate(names):
            addr = base + 16*i
            if not (t.read(addr+8, 8) == struct.pack("<Q", len(key))):
                raise AssertionError()
            if not (t.read(t.rel[addr], len(key)) == key):
                raise AssertionError()
            print(hex(addr), hex(t.rel[addr]), key)
    for site in (0x27c1b66, 0x27c3706):
        bound = struct.pack("<I", (1 << 20)//56)
        if not (t.read(site, 16) == bytes.fromhex("4881fa")+bound+b"\xbb"+bound+bytes.fromhex("480f42da")):
            raise AssertionError()


def data(t, obj, sym, dest):
    if dest == 0x5f7454:
        return m.data(t, obj, sym, dest, None)
    if not (dest == 0x642c0d0):
        raise AssertionError()
    j, pos, _ = obj.referent(sym, 0)
    k, literal, add = obj.relocs[j][pos]
    if not ((k, add) == (1, 0)):
        raise AssertionError()
    index, start, _ = obj.referent(literal, 0)
    for label, location, path in [
        ("source", obj.bytes(j)[pos:pos+24], obj.bytes(index)[start:]),
        ("target", t.read(dest, 24), t.read(t.rel[dest], 61)),
    ]:
        ptr, size, line, column = struct.unpack("<QQII", location)
        if not ((ptr, line, column) == (0, 1641, 21)):
            raise AssertionError()
        if not (path[:size].endswith(b"/src/private/de.rs")):
            raise AssertionError()
        print(label, "serde src/private/de.rs", line, column)


def visitor(objects, codec):
    words = ["ReferenceOracleScalar", "UnvalidatedReferenceOracleConfigChange",
             "rmp_serde" if "MessagePack" in codec else "serde_json",
             "MapDeserializer" if "Content" in codec else "MapAccess"]
    words += ["next_entry_seed"] if codec.endswith("entry") else ["MapVisitor", "visit_map"]
    pair, = [(o, f) for o in objects for f in o.funcs if all(w in f[0] for w in words)]
    return pair


def main(first, second, control):
    if not (__debug__ and len({Path(x).resolve() for x in (first, second, control)}) == 3):
        raise AssertionError()
    t = v.state.Target()
    if not (v.sha(t.raw) == v.SHA):
        raise AssertionError()
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0])
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        for sec, slot, kind, name in [(".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            if not (r["r_info_type"] == kind and r["r_addend"] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name):
                raise AssertionError()
            print(hex(slot), name, kind)
    objects = []
    for i in range(8):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", i, v.sha(p.read_bytes()))
        objects.append(v.state.Obj(p))
    p, q = [next(Path(root).glob("map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.12.rcgu.o.rcgu.o"))
            for root in (first, second)]
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    print("equal state objects", v.sha(p.read_bytes()))
    objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    if not (len(controls) == 6):
        raise AssertionError()
    for units, collection, codec, size, a in [
        (6, controls, "JSON", 627, 0x27b5240),
        (6, controls, "Content MessagePack", 626, 0x27c1b40),
        (6, controls, "Content JSON", 604, 0x27c36e0),
    ]:
        _, other = visitor(collection, codec)
        n = frames[a]["end"] - a
        if not (len(other[1]) == size != n):
            raise AssertionError()
        print("extent mismatch", units, codec, hex(a), size, n,
              v.sha(other[1]), v.sha(t.read(a, n)), other[0])
    trace(t, frames)
    records, bodies, bindings = [], b"", {}
    # The direct MessagePack map was registered earlier, so use it as a holdout.
    obj, fn = visitor(objects, "MessagePack")
    a = 0x27bf360
    if not (len(fn[1]) == t.fde[a]-a == 968):
        raise AssertionError()
    if not (not v.state.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    v.unwind(obj, fn, t, frames[a])
    rel = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fn[2]]
    result = v.compare(fn[1], t.read(a, 968), rel)
    if not (result["relocation_qualified"]):
        raise AssertionError()
    if not (v.sha(fn[1]) == "fcc51305f363bc6a60166fb3874b1ed984e7386383a327f90b8ddf77e7360fa0"):
        raise AssertionError()
    print("registered control", hex(a), v.sha(fn[1]), result)
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = visitor(objects, marker)
        name, code, fields, _, _ = fn
        n = len(code)
        if not (caller <= site <= frames[caller]["end"]-5):
            raise AssertionError()
        b = t.read(site, 5)
        if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == a):
            raise AssertionError()
        print(hex(caller), hex(site), b.hex())
        if not (frames[a]["end"] == t.fde[a] == a+n):
            raise AssertionError()
        cfi, lsda = v.unwind(obj, fn, t, frames[a])
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        if not (not errors):
            raise AssertionError(errors)
        print(counts)
        target = t.read(a, n)
        rels, refs = [], []
        for (x, k, s, add), dest in zip(fields, edges, strict=True):
            label = s.name or obj.sections[s["st_shndx"]].name
            if not (bindings.setdefault(label, dest) == dest):
                raise AssertionError()
            if not (add == -4 and k in (2, 4, 9) and a+x+4+v.i32(target, x) == dest):
                raise AssertionError()
            resolved = dest
            if k == 9:
                resolved = t.rel[dest]
                if not (resolved == GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                data(t, obj, s, dest)
            # A section relocation binds within the same object, even for identical names.
            candidates = objects if s.name else [obj]
            helpers = m.child(t, candidates, label, resolved) if resolved in frames else []
            lengths = {0x2da6f50: (443, 449), 0x2e322d0: (110, 123), 0x43bbe90: (88, 100),
                       0x2100f20: (5044, 4924), 0x2062270: (3842, 3743)}
            if resolved in lengths:
                if not (len(helpers) == 1 and helpers[0][1:] == (*lengths[resolved], False)):
                    raise AssertionError()
            elif k == 4 and dest in frames:
                if not (helpers and all(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
            if dest == 0x277b650:
                if not (not s.name and label.startswith(".text.") and "drop_in_place" in label):
                    raise AssertionError()
            if dest in PLAN:
                if not (label == visitor(objects, PLAN[dest][0])[1][0]):
                    raise AssertionError()
            print("child unit, source size, target size, qualified", helpers)
            print(hex(x), k, add, hex(dest), hex(resolved), label)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[n]))

        def matches(b):
            return (len(b) == n and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, edges, strict=True)))

        if not (matches(target) and not matches(t.read(a+1, n))):
            raise AssertionError()
        if not (not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        same_layout = [p for p in t.bylen[n] if all(t.read(p+l, r-l) == code[l:r] for l, r in spans)]
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, edges, strict=True))]
        if not (exact == [a] and sorted(same_layout) == [a]+TWINS.get(a, [])):
            raise AssertionError()
        for p in TWINS.get(a, []):
            other = [p+x+4+v.i32(t.read(p+x, 4), 0) for x, *_ in fields]
            if not (other[0] != edges[0] and other[3] != edges[3]):
                raise AssertionError()
            print("rejected twin", hex(p), [hex(d) for d in other])
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact])
        x = fields[0][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x1d75560-a-x-4)
        if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
            raise AssertionError()
        for i in range(8*n):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            if not (not matches(bad)):
                raise AssertionError()
        stats = v.compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected alternate edge, shift, length +/-1 and", 8*n, "bit flips", stats)
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=[[caller, site]], symbol=name,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (len({r["source_body_sha256"] for r in records}) == len(CASES)):
        raise AssertionError()
    info = json.dumps(dict(target_sha256=v.SHA, records=records), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:4])
