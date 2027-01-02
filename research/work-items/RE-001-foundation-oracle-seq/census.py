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
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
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
    if not (pos == 0):
        raise AssertionError()
    if dest == 0x642c1c8:
        (ptr, size, line, col) = struct.unpack("<QQII", raw)
        if not ((ptr, line, col) == (0, 1575, 21)):
            raise AssertionError()
        if not (struct.unpack("<QQII", t.read(dest, 24)) == (0, 61, line, col)):
            raise AssertionError()
        k, literal, add = obj.relocs[j][0]
        if not ((k, add) == (1, 0)):
            raise AssertionError()
        index, start, _ = obj.referent(literal, 0)
        if not (obj.bytes(index)[start:start+size].endswith(b"/src/private/de.rs")):
            raise AssertionError()
        if not (t.read(t.rel[dest], 61).endswith(b"/src/private/de.rs")):
            raise AssertionError()
        print("path lengths and location", size, 61, line, col)
        return
    shape, target, tag = {
        0x64272e8: ((0, 0, 1, 0), 0x26a13d0, "TupleVisitor"),
        0x642c100: ((0, 8, 8, 0), 0x5c4ef80, "ExpectedInSeq"),
    }[dest]
    if not (raw == struct.pack("<4Q", *shape) == t.read(dest, 32)):
        raise AssertionError()
    if not ([i for i in range(32) if dest+i in t.rel] == list(obj.relocs[j]) == [24]):
        raise AssertionError()
    k, fmt, add = obj.relocs[j][24]
    if not ((k, add, t.rel[dest+24]) == (1, 0, target)):
        raise AssertionError()
    if not (tag in fmt.name and "Expected3fmt" in fmt.name):
        raise AssertionError()
    helper, = m.child(t, objects, fmt.name, target)
    if not (helper[-1]):
        raise AssertionError()
    print("vtable", hex(dest), raw.hex(), hex(target), helper, fmt.name)


def visitor(objects, codec):
    words = ["ReferenceOracleScalar", "UnvalidatedReferenceOracleConfigChange",
             "rmp_serde" if "MessagePack" in codec else "serde_json",
             "content", "SeqDeserializer", "next_element_seed"]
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
    p, q = [next(Path(root).glob("map_rows_bin.serde-*.serde.*-cgu.0.rcgu.o.rcgu.o"))
            for root in (first, second)]
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    print("equal serde objects", v.sha(p.read_bytes()))
    objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    if not (len(controls) == 6):
        raise AssertionError()
    previous = json.loads((PACKET.parent / "RE-001-foundation-oracle-scalar/census.json").read_bytes())
    if not (previous["target_sha256"] == v.SHA):
        raise AssertionError()
    records, bodies, bindings = [], b"", {}
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = visitor(objects, marker)
        _, alt = visitor(controls, marker)
        if not (alt[1] == fn[1]):
            raise AssertionError()
        print("six-unit control", marker, v.sha(alt[1]))
        builder = {0x21e70d0: 0x27f944a, 0x21ea740: 0x28127a0}[a]
        if not (site < builder < frames[caller]["end"]-4):
            raise AssertionError()
        call = t.read(builder, 5)
        if not (call[0] == 0xe8 and builder+5+v.i32(call, 1) == 0x2da6f50):
            raise AssertionError()
        if not (t.read(caller+38, 7) == bytes.fromhex("4881fa24490000")):
            raise AssertionError()
        if not (t.read(caller+64, 4) == bytes.fromhex("4c6bfb38")):
            raise AssertionError()
        print("caller row size 56, limit 18724, builder", hex(builder), call.hex())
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
                if not (resolved == v.GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                data(t, obj, s, dest, objects)
            # A section relocation binds within the same object, even for identical names.
            candidates = objects if s.name else [obj]
            helpers = m.child(t, candidates, label, resolved) if resolved in frames else []
            lengths = {0x2100f20: (5044, 4924), 0x2062270: (3842, 3743)}
            if resolved in lengths:
                if not (len(helpers) == 1 and helpers[0][1:] == (*lengths[resolved], False)):
                    raise AssertionError()
            elif k == 4 and dest in frames:
                if not (helpers and all(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
            print("child unit, source size, target size, qualified", helpers)
            print(hex(x), k, add, hex(dest), hex(resolved), label)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        entry = {0x21e70d0: 0x21e6e40, 0x21ea740: 0x21e6a90}[a]
        prior, = [r for r in previous["records"] if r["start"] == entry]
        for ref in refs[3:5]:
            match, = [r for r in prior["references"] if r["destination"] == ref["destination"]]
            if not (ref["symbol"] == match["symbol"]):
                raise AssertionError()
            print("shared reader", hex(entry), hex(ref["destination"]))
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
        for p in TWINS[a]:
            other = [p+x+4+v.i32(t.read(p+x, 4), 0) for x, *_ in fields]
            for index in (3, 4):
                x = fields[index][0]
                if not (other[index] != edges[index]):
                    raise AssertionError()
                wrong = bytearray(target)
                struct.pack_into("<i", wrong, x, other[index]-a-x-4)
                if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
                    raise AssertionError()
            print("rejected twin", hex(p), [hex(d) for d in other])
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact])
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
