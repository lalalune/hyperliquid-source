"""Check the JSON map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-margin-json-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Visitor type marker, caller FDE, call site and ordered destinations in the ELF.
PLAN = {
    0x27969d0: ('MarginTable', 0x2d69620, 0x2d69855, [
        0x1db9350, 0x1dbe4c0, 0x1dbbaf0, 0x64e6698, 0x23289d0, 0x64df4a0,
        0x2da0cd0, 0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50, 0x27773e0,
        0x64df4c0, 0x2779620, 0x63f0a50, 0x64df4c0]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64e6698: 0x43bc2f0}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = 628, PLAN[a][0]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON MapVisitor::visit_map, MarginTableId to {label} ({a:#x})",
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


def trace_table(t, objects, frames):
    for caller, site, callee in [
        (0x1effb60, 0x1f00254, 0x2d69620), (0x1effb60, 0x1f00c25, 0x2d69620),
        (0x1dbbaf0, 0x1dbbb83, 0x1f14120), (0x1c3a7f0, 0x1c3ac5a, 0x1923c70),
        (0x1923c70, 0x1923da5, 0x2796500), (0x2796500, 0x2796648, 0x17e4bb0),
        (0x2796500, 0x279666f, 0x1a05030),
    ]:
        if not (caller <= site <= frames[caller]["end"]-5 and callee in frames):
            raise AssertionError()
        raw = t.read(site, 5)
        if not (raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee):
            raise AssertionError()
        print(hex(caller), hex(site), raw.hex(), hex(callee))
    for site in (0x1dbbbb8, 0x2796697):
        raw = t.read(site, 6)
        if not (raw[:2] == bytes.fromhex("ff15") and site+6+v.i32(raw, 2) == 0x64e4ce8):
            raise AssertionError()
        if not (t.rel[0x64e4ce8] == 0x3896d80 and 0x3896d80 in frames):
            raise AssertionError()
        print(hex(site), raw.hex(), "GOT 0x64e4ce8 -> 0x3896d80")
    raw = t.read(0x2796641, 7)
    if not (raw[:3] == bytes.fromhex("488d15") and 0x2796648+v.i32(raw, 3) == 0x616a3f):
        raise AssertionError()
    if not (t.read(0x2796629, 5) == bytes.fromhex("b90d000000")):
        raise AssertionError()
    if not (t.read(0x616a3f, 13) == b"MarginTableId"):
        raise AssertionError()
    print("0x2796641", raw.hex(), "0x616a3f", t.read(0x616a3f, 13))
    for a, marker, size in [(0x2796500, "visit_map", 1193), (0x1dbbaf0, "next_value_seed", 275)]:
        f, = [f for obj in objects for f in obj.funcs if marker in f[0] and "MarginTable" in f[0]
              and ("StrRead" in f[0]) == (a == 0x1dbbaf0) and (marker != "visit_map" or "MapVisitor" in f[0])]
        n = t.fde[a]-a
        if not (len(f[1]) == size != n):
            raise AssertionError()
        print("extent mismatch", hex(a), size, n, v.sha(f[1]), v.sha(t.read(a, n)), f[0])


def trace_wire(t, objects, frames, visitor):
    # Bind the model through the call chain, without assuming equal seed extents.
    _, k, seed, add = next(r for r in visitor[2] if r[0] == 0xf2)
    if not ((k, add) == (4, -4)):
        raise AssertionError()
    fn, = [f for obj in objects for f in obj.funcs if f[0] == seed.name]
    if not ("next_value_seed" in fn[0] and len(fn[1]) == 275):
        raise AssertionError()
    _, k, reader, add = next(r for r in fn[2] if r[0] == 0x91)
    if not ((k, add) == (4, -4) and "MarginTableSerde" in reader.name):
        raise AssertionError()
    obj, child = next((obj, f) for obj in objects for f in obj.funcs if f[0] == reader.name)
    a = 0x1f14120
    if not (frames[a]["end"]-a == len(child[1]) == 3654):
        raise AssertionError()
    target = t.read(a, 3654)
    rels = [dict(offset=x, width=4, kind=k, addend=add) for x, k, _, add in child[2]]
    stats = v.compare(child[1], target, rels)
    if not (len(rels) == 84 and stats["relocation_qualified"]):
        raise AssertionError()
    counts, errors, _ = v.state.operand_check(t, obj, child, a)
    if not (not errors):
        raise AssertionError(errors)
    print("wire", hex(a), reader.name, v.sha(child[1]), v.sha(target), counts, stats)
    v.unwind(obj, child, t, frames[a])
    for off, dest, word in [(0x208, 0x456030, b"collateral_token"),
                            (0x602, 0x5d1df8, b"description"), (0x787, 0x5d4457, b"margin_tiers")]:
        _, k, sym, add = next(r for r in child[2] if r[0] == off)
        if not ((k, add) == (2, -4) and a+off+4+v.i32(target, off) == dest):
            raise AssertionError()
        j, pos, _ = obj.referent(sym, 0)
        if not (obj.bytes(j)[pos:pos+len(word)] == word == t.read(dest, len(word))):
            raise AssertionError()
        print("field", hex(dest), word)


def main(first, second):
    if not (__debug__ and len({Path(x).resolve() for x in (first, second)}) == 2):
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
    for i in range(6):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", i, v.sha(p.read_bytes()))
        objects.append(v.state.Obj(p))
    trace_table(t, objects, frames)
    records, bodies, bindings = [], b"", {}
    for a in PLAN:
        obj = objects[3]
        marker, caller, site, edges = PLAN[a]

        def wanted(f):
            return ("visit_map" in f[0] and "MapVisitor" in f[0] and marker in f[0] and "MarginTableId" in f[0]
                    and "StrRead" in f[0])
        fn, = filter(wanted, obj.funcs)
        trace_wire(t, objects, frames, fn)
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
                m.data(t, obj, s, dest, objects[0])
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if dest in (0x1db9350, 0x1dbe4c0, 0x64e6698, 0x23289d0, 0x27773e0, 0x2779620, 0x2e322d0):
                if not (any(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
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
    main(*sys.argv[1:3])
