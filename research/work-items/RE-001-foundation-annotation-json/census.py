"""Check the PerpDex annotation map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-annotation-json-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x27a3a60: ("JSON", 0x2d5c5d0, 0x2d5c805, [
        0x1db9350, 0x1dbe640, 0x1dbb230, 0x64e67d8, 0x230ac20, 0x64df4a0, 0x2dae0d0,
        0x5f7454, 0x2e322d0, 0x2783680, 0x2775140, 0x63f0a50, 0x2775140, 0x63f0a50]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e67d8: 0x43bcbb0, 0x64df498: 0x141e264}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = 699, PLAN[a][0]
        assert row["start"] == a and row["end"] == a + size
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


baseline = importlib.util.spec_from_file_location("annotations", ROOT / "research/work-items" /
                                                 "RE-001-foundation-annotation-maps/census.py")
ann = importlib.util.module_from_spec(baseline)
baseline.loader.exec_module(ann)


def follow(t, frames, objects, label, address):
    (obj, fn), = [(o, f) for o in objects for f in o.funcs if f[0] == label.removeprefix(".text.")]
    name, code, fields, _, _ = fn
    n = frames[address]["end"] - address
    assert n == len(code)
    target = t.read(address, n)
    rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
    stats = v.compare(code, target, rels)
    counts, errors, _ = v.state.operand_check(t, obj, fn, address)
    assert stats["relocation_qualified"] and not errors, errors
    print("witness", hex(address), stats["raw_equal_bytes"], n, counts, v.sha(code), v.sha(target), flush=True)
    cfi, lsda = v.unwind(obj, fn, t, frames[address]) if frames[address]["lsda"] else (None, None)
    refs = []
    for x, k, sym, add in fields:
        dest = address + x - add + v.i32(target, x)
        actual = t.rel[dest] if k == 9 else dest
        symbol = sym.name or obj.sections[sym["st_shndx"]].name
        refs.append(dict(symbol=symbol, destination=dest, resolved=actual))
    return dict(start=address, symbol=name, cfi=cfi, lsda=lsda, comparison=stats, relocations=rels,
                references=refs, source_body_sha256=v.sha(code), target_body_sha256=v.sha(target))


def main(first, second, control):
    assert __debug__ and len({Path(x).resolve() for x in (first, second, control)}) == 3
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0], flush=True)
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(), flush=True)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        for sec, slot, kind, name in [(".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            assert r["r_info_type"] == kind and r["r_addend"] == 0
            assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name
            print(hex(slot), name, kind, flush=True)
    objects = []
    for i in range(5):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print("equal objects", i, v.sha(p.read_bytes()), flush=True)
        objects.append(v.state.Obj(p))
    # RawVec::grow_one is instantiated by the external type library.
    p, q = [next(Path(root).glob("map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.12.rcgu.o.rcgu.o"))
            for root in (first, second)]
    assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
    print("equal helper objects", v.sha(p.read_bytes()), flush=True)
    objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    assert len(controls) == 6
    for units, collection, codec, size, a in [
        (6, controls, "JSON", 743, 0x27a3a60),
        (6, controls, "MessagePack", 1130, 0x27a1da0),
    ]:
        _, other = ann.visitor(collection, codec)
        n = frames[a]["end"] - a
        assert len(other[1]) == size != n
        print("extent mismatch", units, codec, hex(a), size, n,
              v.sha(other[1]), v.sha(t.read(a, n)), other[0], flush=True)
    ann.trace(t, frames)
    records, bodies, bindings = [], b"", {}
    _, partner = ann.visitor(objects, "MessagePack")
    assert partner[1] == (ROOT / ann.PACKET / "bodies.bin").read_bytes()
    print("uncounted companion", hex(0x27a1da0), v.sha(partner[1]), flush=True)
    witnesses = []
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = ann.visitor(objects, marker)
        name, code, fields, _, _ = fn
        n = len(code)
        assert caller <= site <= frames[caller]["end"]-5
        b = t.read(site, 5)
        assert b[0] == 0xe8 and site+5+v.i32(b, 1) == a
        print(hex(caller), hex(site), b.hex(), flush=True)
        assert frames[a]["end"] == t.fde[a] == a+n
        cfi, lsda = v.unwind(obj, fn, t, frames[a])
        counts, errors, _ = v.state.operand_check(t, obj, fn, a)
        assert not errors, errors
        print(counts, flush=True)
        target = t.read(a, n)
        rels, refs = [], []
        for (x, k, s, add), dest in zip(fields, edges, strict=True):
            label = s.name or obj.sections[s["st_shndx"]].name
            assert bindings.setdefault(label, dest) == dest
            assert add == -4 and k in (2, 4, 9) and a+x+4+v.i32(target, x) == dest
            resolved = dest
            if k == 9:
                resolved = t.rel[dest]
                assert resolved == GOT[dest] and resolved in frames
            elif dest == 0x63f0a50:
                assert label == "_Unwind_Resume"
            elif dest not in frames:
                assert k == 2
                m.data(t, obj, s, dest, objects[0])
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if dest in (0x1db9350, 0x1dbb230, 0x2dae0d0, 0x230ac20, 0x2e322d0, 0x2783680, 0x2775140):
                assert helpers and all(row[-1] for row in helpers), (hex(dest), helpers)
            if dest == 0x1dbe640:
                assert helpers == [(2, 175, 184, False)]
            if dest == 0x64e67d8:
                assert "grow_one" in label and helpers == [(5, 88, 100, False)]
            if dest in (0x1dbb230, 0x2dae0d0):
                w = follow(t, frames, objects, label, dest)
                witnesses.append(w)
                if dest == 0x1dbb230:
                    edge, = [r for r in w["references"] if r["destination"] == 0x1f58e60]
                    assert "Annotation" in edge["symbol"]
                    witnesses.append(follow(t, frames, objects, edge["symbol"], edge["destination"]))
            print("child unit, source size, target size, qualified", helpers, flush=True)
            print(hex(x), k, add, hex(dest), hex(resolved), label, flush=True)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[n]))

        def matches(b):
            return (len(b) == n and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, edges, strict=True)))

        assert matches(target) and not matches(t.read(a+1, n))
        assert not matches(target[:-1]) and not matches(target+b"\0")
        same_layout = [p for p in t.bylen[n] if all(t.read(p+l, r-l) == code[l:r] for l, r in spans)]
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, edges, strict=True))]
        assert exact == same_layout == [a]
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact], flush=True)
        x = fields[0][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x1d75560-a-x-4)
        assert v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
        for i in range(8*n):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        stats = v.compare(code, target, rels)
        assert stats["relocation_qualified"]
        print("Rejected alternate edge, shift, length +/-1 and", 8*n, "bit flips", stats, flush=True)
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=[[caller, site]], symbol=name,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    assert len({r["source_body_sha256"] for r in records}) == len(CASES)
    info = json.dumps(dict(target_sha256=v.SHA, records=records, witnesses=witnesses), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
