"""Check the two Serde sequence seeds for oracle scalar maps, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-oracle-seq-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x21e70d0: ("Content JSON", 0x27f9290, 0x27f934b, [
        0x64272e8, 0x2cf1300, 0x282a5e0, 0x2001d60, 0x2062270, 0x282a5e0,
        0x64272e8, 0x21df140, 0x642c100, 0x2cf1300, 0x64df4a0, 0x642c1c8,
        0x64df520, 0x64df4a0, 0x63f0a50, 0x21d8eb0, 0x64df4c0, 0x282a5e0, 0x63f0a50, 0x64df4c0]),
    0x21ea740: ("Content MessagePack", 0x28125e0, 0x281269b, [
        0x64272e8, 0x17fbb40, 0x282a5e0, 0x1ff8980, 0x2100f20, 0x282a5e0,
        0x64272e8, 0x21df0a0, 0x642c100, 0x17fbb40, 0x64df4a0, 0x642c1c8,
        0x64df520, 0x64df4a0, 0x63f0a50, 0x21d8eb0, 0x64df4c0, 0x282a5e0, 0x63f0a50, 0x64df4c0]),
}
CASES = sorted(PLAN)
TWINS = {0x21e70d0: [0x3b7be70], 0x21ea740: [0x3b7fc90, 0x57b6410]}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = [807, 1023][i], PLAN[a][0]
        assert row["start"] == a and row["end"] == a + size
        role = "serde SeqDeserializer::next_element_seed"
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"{role} {label}, ReferenceOracleScalar to UnvalidatedReferenceOracleConfigChange ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            dependency="vendored-crates", source_kind="serde 1.0.229, rustc 1.95.0 ThinLTO with vote model",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


maps = importlib.util.spec_from_file_location("maps", ROOT / "research/work-items" / "RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(maps)
maps.loader.exec_module(m)


def data(t, obj, sym, dest, objects):
    j, pos, _ = obj.referent(sym, 0)
    raw = obj.bytes(j)
    assert pos == 0
    if dest == 0x642c1c8:
        (ptr, size, line, col) = struct.unpack("<QQII", raw)
        assert (ptr, line, col) == (0, 1575, 21)
        assert struct.unpack("<QQII", t.read(dest, 24)) == (0, 61, line, col)
        k, literal, add = obj.relocs[j][0]
        assert (k, add) == (1, 0)
        index, start, _ = obj.referent(literal, 0)
        assert obj.bytes(index)[start:start+size].endswith(b"/src/private/de.rs")
        assert t.read(t.rel[dest], 61).endswith(b"/src/private/de.rs")
        print("path lengths and location", size, 61, line, col, flush=True)
        return
    shape, target, tag = {
        0x64272e8: ((0, 0, 1, 0), 0x26a13d0, "TupleVisitor"),
        0x642c100: ((0, 8, 8, 0), 0x5c4ef80, "ExpectedInSeq"),
    }[dest]
    assert raw == struct.pack("<4Q", *shape) == t.read(dest, 32)
    assert [i for i in range(32) if dest+i in t.rel] == list(obj.relocs[j]) == [24]
    k, fmt, add = obj.relocs[j][24]
    assert (k, add, t.rel[dest+24]) == (1, 0, target)
    assert tag in fmt.name and "Expected3fmt" in fmt.name
    helper, = m.child(t, objects, fmt.name, target)
    assert helper[-1]
    print("vtable", hex(dest), raw.hex(), hex(target), helper, fmt.name, flush=True)


def visitor(objects, codec):
    words = ["ReferenceOracleScalar", "UnvalidatedReferenceOracleConfigChange",
             "rmp_serde" if "MessagePack" in codec else "serde_json",
             "content", "SeqDeserializer", "next_element_seed"]
    pair, = [(o, f) for o in objects for f in o.funcs if all(w in f[0] for w in words)]
    return pair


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
    for i in range(8):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print("equal objects", i, v.sha(p.read_bytes()), flush=True)
        objects.append(v.state.Obj(p))
    p, q = [next(Path(root).glob("map_rows_bin.serde-*.serde.*-cgu.0.rcgu.o.rcgu.o"))
            for root in (first, second)]
    assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
    print("equal serde objects", v.sha(p.read_bytes()), flush=True)
    objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    assert len(controls) == 6
    previous = json.loads((PACKET.parent / "RE-001-foundation-oracle-scalar/census.json").read_bytes())
    assert previous["target_sha256"] == v.SHA
    records, bodies, bindings = [], b"", {}
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = visitor(objects, marker)
        _, alt = visitor(controls, marker)
        assert alt[1] == fn[1]
        print("six-unit control", marker, v.sha(alt[1]), flush=True)
        builder = {0x21e70d0: 0x27f944a, 0x21ea740: 0x28127a0}[a]
        assert site < builder < frames[caller]["end"]-4
        call = t.read(builder, 5)
        assert call[0] == 0xe8 and builder+5+v.i32(call, 1) == 0x2da6f50
        assert t.read(caller+38, 7) == bytes.fromhex("4881fa24490000")
        assert t.read(caller+64, 4) == bytes.fromhex("4c6bfb38")
        print("caller row size 56, limit 18724, builder", hex(builder), call.hex(), flush=True)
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
                assert resolved == v.GOT[dest] and resolved in frames
            elif dest == 0x63f0a50:
                assert label == "_Unwind_Resume"
            elif dest not in frames:
                assert k == 2
                data(t, obj, s, dest, objects)
            # A section relocation binds within the same object, even for identical names.
            candidates = objects if s.name else [obj]
            helpers = m.child(t, candidates, label, resolved) if resolved in frames else []
            lengths = {0x2100f20: (5044, 4924), 0x2062270: (3842, 3743)}
            if resolved in lengths:
                assert len(helpers) == 1 and helpers[0][1:] == (*lengths[resolved], False)
            elif k == 4 and dest in frames:
                assert helpers and all(row[-1] for row in helpers), (hex(dest), helpers)
            print("child unit, source size, target size, qualified", helpers, flush=True)
            print(hex(x), k, add, hex(dest), hex(resolved), label, flush=True)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        entry = {0x21e70d0: 0x21e6e40, 0x21ea740: 0x21e6a90}[a]
        prior, = [r for r in previous["records"] if r["start"] == entry]
        for ref in refs[3:5]:
            match, = [r for r in prior["references"] if r["destination"] == ref["destination"]]
            assert ref["symbol"] == match["symbol"]
            print("shared reader", hex(entry), hex(ref["destination"]), flush=True)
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
        assert exact == [a] and sorted(same_layout) == [a]+TWINS.get(a, [])
        for p in TWINS[a]:
            other = [p+x+4+v.i32(t.read(p+x, 4), 0) for x, *_ in fields]
            for index in (3, 4):
                x = fields[index][0]
                assert other[index] != edges[index]
                wrong = bytearray(target)
                struct.pack_into("<i", wrong, x, other[index]-a-x-4)
                assert v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
            print("rejected twin", hex(p), [hex(d) for d in other], flush=True)
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact], flush=True)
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
    info = json.dumps(dict(target_sha256=v.SHA, records=records), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
