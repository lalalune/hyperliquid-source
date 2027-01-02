"""Check the PerpDex annotation map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-annotation-maps-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x27a1da0: ("MessagePack", 0x1c28a60, 0x1c28b95, [
        0x64df480, 0x45a0d0, 0x17d0760, 0x1917dc0, 0x64e67d8, 0x2dae0d0, 0x230ac20,
        0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df498, 0x2783680, 0x2775140, 0x63f0a50,
        0x2775140, 0x63f0a50]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e67d8: 0x43bcbb0, 0x64df498: 0x141e264}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = 1073, PLAN[a][0]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map {label} MapVisitor::visit_map, Perp to Annotation ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, independent map visitor with layout stand-ins",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


maps = importlib.util.spec_from_file_location("maps", ROOT / "research/work-items" / "RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(maps)
maps.loader.exec_module(m)


def trace(t, frames):
    for caller, site, callee in [
        (0x19fd1b0, 0x19fd611, 0x1c28a60), (0x19fd1b0, 0x19ff019, 0x1c28a60),
        (0x1ee7330, 0x1ee77f3, 0x2d5c5d0), (0x1ee7330, 0x1ee8811, 0x2d5c5d0),
        (0x1c28a60, 0x1c28b95, 0x27a1da0), (0x2d5c5d0, 0x2d5c805, 0x27a3a60),
        (0x27a1da0, 0x27a1eda, 0x1917dc0), (0x27a3a60, 0x27a3b81, 0x1dbb230),
        (0x1dbb230, 0x1dbb2c7, 0x1f58e60),
        (0x27a1da0, 0x27a2073, 0x2dae0d0), (0x27a3a60, 0x27a3c7f, 0x2dae0d0),
        (0x27a1da0, 0x27a2133, 0x230ac20), (0x27a3a60, 0x27a3c33, 0x230ac20),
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

    if not (t.read(0x27a1ea5, 5) == bytes.fromhex("b904000000")):
        raise AssertionError()
    lea(0x27a1eb2, 0x45a0d0, b"Perp")
    lea(0x1f5a06a, 0x6426810, b"")
    if not (t.rel[0x6426810+24] == 0x27736d0 in frames):
        raise AssertionError()
    if not (t.read(0x27736e2, 5) == bytes.fromhex("ba11000000")):
        raise AssertionError()
    lea(0x27736db, 0x7b9873, b"struct Annotation")
    for key, rmp, json in [
        (b"l", 0x1919d06, 0x1f5a0b1), (b"c", 0x1919be9, 0x1f5a09f),
        (b"d", 0x1919b0b, 0x1f5a0a8), (b"n", 0x1919b7a, 0x1f5a0c3),
        (b"k", 0x1919c58, 0x1f5a0ba),
    ]:
        for base, site in [(0x1917dc0, rmp), (0x1f58e60, json)]:
            if not (base <= site <= frames[base]["end"] - 7):
                raise AssertionError()
            lea(site, site+7+v.i32(t.read(site, 7), 3), key)


def visitor(objects, codec):
    pair, = [(o, f) for o in objects for f in o.funcs
             if all(word in f[0] for word in ("MapVisitor", "visit_map", "Perp", "Annotation"))
             and ("StrRead" in f[0]) == (codec == "JSON")]
    if not (("rmp_serde" if codec == "MessagePack" else "serde_json") in pair[1][0]):
        raise AssertionError()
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
    for i in range(4):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", i, v.sha(p.read_bytes()))
        objects.append(v.state.Obj(p))
    # RawVec::grow_one is instantiated by the external type library.
    p, q = [next(Path(root).glob("map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.12.rcgu.o.rcgu.o"))
            for root in (first, second)]
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    print("equal helper objects", v.sha(p.read_bytes()))
    objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    if not (len(controls) == 6):
        raise AssertionError()
    for units, collection, codec, size, a in [
        (4, objects, "JSON", 882, 0x27a3a60),
        (6, controls, "JSON", 683, 0x27a3a60),
        (6, controls, "MessagePack", 1057, 0x27a1da0),
    ]:
        _, other = visitor(collection, codec)
        n = frames[a]["end"] - a
        if not (len(other[1]) == size != n):
            raise AssertionError()
        print("extent mismatch", units, codec, hex(a), size, n,
              v.sha(other[1]), v.sha(t.read(a, n)), other[0])
    trace(t, frames)
    records, bodies, bindings = [], b"", {}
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
                if dest == 0x45a0d0:
                    (owner, symbol), = [(o, u) for o in objects for u in o.st.get_symbol_by_name(s.name) or []
                                     if u["st_shndx"] != "SHN_UNDEF"]
                    j, pos, _ = owner.referent(symbol, 0)
                    if not (owner.bytes(j)[pos:pos+4] == t.read(dest, 4) == b"Perp"):
                        raise AssertionError()
                else:
                    m.data(t, obj, s, dest, objects[0])
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if dest in (0x17d0760, 0x2dae0d0, 0x230ac20, 0x18bdb30, 0x2783680, 0x2775140):
                if not (helpers and all(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
            if dest == 0x1917dc0:
                if not ("Annotation" in label and helpers == [(0, 8970, 8963, False)]):
                    raise AssertionError()
            if dest == 0x64e67d8:
                if not ("grow_one" in label and helpers == [(4, 88, 100, False)]):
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
        if not (exact == same_layout == [a]):
            raise AssertionError()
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
