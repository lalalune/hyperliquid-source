"""Compare the converted margin-table MessagePack visitor and check the two wire paths."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-margin-rmp-"
spec = importlib.util.spec_from_file_location(
    "maps", ROOT / "research/work-items/RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v

VISITOR = 0x2796500
SIZES = {VISITOR: 1217}
CASES = [VISITOR]
CALLS = {VISITOR: [(0x1923c70, 0x1923da5)]}
EDGES = {VISITOR: [
    0x64df480, 0x64df498, 0x616a3f, 0x17e4bb0, 0x1a05030, 0x64e4ce8, 0x64e6698,
    0x2da0cd0, 0x23289d0, 0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df4a0, 0x63f0a50,
    0x27773e0, 0x64df4c0, 0x2779620, 0x63f0a50, 0x64df4c0]}
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64e4ce8: 0x3896d80,
       0x64e6698: 0x43bc2f0, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}
EXTERNAL = {0x6355830: "_rjem_malloc", 0x141e264: "handle_error",
            0x635de30: "_rjem_sdallocx", 0x1680cab: "panic_in_cleanup"}
GAPS = {0x1a05030: (6741, 6813), 0x3896d80: (623, 315), 0x43bc2f0: (94, 100),
        0x2da0cd0: (4019, 442), 0x23289d0: (180, 180)}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = SIZES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map MessagePack visit_map, MarginTableId to MarginTable ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, SmallMap visitor and consuming margin conversion",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def objects_for(first, second):
    objects = []
    for pattern, count in [("map_rows.*", 3), ("margin.*", 1)]:
        paths = sorted(Path(first).glob(f"map_rows_bin.{pattern}.rcgu.o.rcgu.o"))
        if not (len(paths) == count):
            raise AssertionError()
        for path in paths:
            q = Path(second)/path.name
            if not (not path.samefile(q) and path.read_bytes() == q.read_bytes()):
                raise AssertionError()
            print("equal objects", path.name, v.sha(path.read_bytes()))
            objects.append(v.state.Obj(path))
    return objects


def visitor(objects):
    pair, = [(o, f) for o in objects for f in o.funcs if all(x in f[0] for x in
             ("MapVisitor", "visit_map", "rmp_serde", "13MarginTableId", "11MarginTable"))]
    return pair


def anchors(t, frames):
    for base, site, kind, dest in [
        (0x1c3a7f0, 0x1c3ac5a, "e8", 0x1923c70),
        (VISITOR, 0x2796648, "e8", 0x17e4bb0),
        (VISITOR, 0x279666f, "e8", 0x1a05030),
        (VISITOR, 0x2796697, "ff15", 0x64e4ce8),
        (0x27969d0, 0x2796ac1, "e8", 0x1dbbaf0),
        (0x1dbbaf0, 0x1dbbb83, "e8", 0x1f14120),
        (0x1dbbaf0, 0x1dbbbb8, "ff15", 0x64e4ce8),
        (0x37426b0, 0x374285d, "ff15", 0x64e4ce8),
    ]:
        n = len(bytes.fromhex(kind))
        b = t.read(site, n+4)
        if not (base <= site <= frames[base]["end"]-len(b)):
            raise AssertionError()
        if not (b[:n].hex() == kind and site+len(b)+v.i32(b, n) == dest):
            raise AssertionError()
        print(hex(site), b.hex(), hex(dest))
    if not (t.rel[0x64e4ce8] == 0x3896d80):
        raise AssertionError()
    if not (frames[0x37426b0]["end"] - 0x37426b0 == 1143):
        raise AssertionError()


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
    objects = objects_for(first, second)
    anchors(t, frames)
    records, bodies, bindings = [], b"", {}
    witnesses = {}
    for a in CASES:
        edges = EDGES[a]
        obj, fn = visitor(objects)
        name, code, fields, _, _ = fn
        n = len(code)
        if not (n == SIZES[a]):
            raise AssertionError()
        for caller, site in CALLS[a]:
            if not (caller <= site <= frames[caller]["end"]-5):
                raise AssertionError()
            b = t.read(site, 5)
            if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == a):
                raise AssertionError()
            print(hex(caller), hex(site), b.hex(), hex(a))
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
                if dest == 0x616a3f:
                    owner, = [o for o in objects for z in o.st.get_symbol_by_name(label) or []
                              if z["st_shndx"] != "SHN_UNDEF"]
                    sym, = owner.st.get_symbol_by_name(label)
                    j, pos, _ = owner.referent(sym, 0)
                    if not (owner.bytes(j)[pos:] == t.read(dest, 13) == b"MarginTableId"):
                        raise AssertionError()
                else:
                    m.data(t, obj, s, dest, None)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                if not (any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)):
                    raise AssertionError()
            if resolved in GAPS:
                if not (len(helpers) == 1 and helpers[0][1:] == (*GAPS[resolved], False)):
                    raise AssertionError()
            elif resolved in EXTERNAL:
                if not (EXTERNAL[resolved] in label):
                    raise AssertionError()
            elif resolved in frames:
                if not (helpers and all(h[-1] for h in helpers)):
                    raise AssertionError((hex(resolved), helpers))
            if resolved in (0x17e4bb0, 0x18bdb30, 0x27773e0, 0x2779620, 0x23289d0):
                unit = objects[helpers[0][0]]
                child, = [f for f in unit.funcs if f[0] == label.removeprefix(".text.")]
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                if not (result["relocation_qualified"] == (resolved != 0x23289d0)):
                    raise AssertionError()
                witnesses[resolved] = dict(start=resolved, symbol=label, comparison=result, relocations=fields2,
                    source_body_sha256=v.sha(child[1]), target_body_sha256=v.sha(raw))
                print("helper", hex(resolved), len(child[1]), result["raw_equal_bytes"],
                      "unmasked differences", len(result["non_relocation_difference_offsets"]))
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
        if not (exact == [a]):
            raise AssertionError((same_layout, exact))
        if not (same_layout == [a]):
            raise AssertionError()
        print("unique layout and destinations", hex(a))
        for j, alternate in [(2, 0x7d251f), (4, 0x3349dc0), (7, 0x3cb6450), (10, 0x79dce8)]:
            x = fields[j][0]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, x, alternate-a-x-4)
            if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
                raise AssertionError()
            print("rejected sibling", hex(a+x), hex(alternate))
        for i in range(8*n):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            if not (not matches(bad)):
                raise AssertionError()
        stats = v.compare(code, target, rels)
        if not (stats["relocation_qualified"]):
            raise AssertionError()
        print("Rejected alternate edge, shift, length +/-1 and", 8*n, "bit flips", stats)
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=CALLS[a], symbol=name,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (len({r["source_body_sha256"] for r in records}) == len(CASES)):
        raise AssertionError()
    info = json.dumps(dict(target_sha256=v.SHA, records=records, witnesses=list(witnesses.values())), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:3])
