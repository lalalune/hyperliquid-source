"""Compare the two integer vote map visitors using the value diagnostics to disambiguate widths."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-vote-integer-json-"
spec = importlib.util.spec_from_file_location(
    "maps", ROOT / "research/work-items/RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v

NARROW, WIDE = 0x27a3730, 0x27a3f90
SIZES = {NARROW: 804, WIDE: 723}
CASES = sorted(SIZES)
TYPES = {NARROW: "NonZeroU32", WIDE: "u64"}
CALLS = {NARROW: [(0x2d99320, 0x2d99555)], WIDE: [(0x2d58620, 0x2d58855)]}
EDGES = {
    a: [0x1db99f0, read, growth, 0x1d75420, 0x64df4a0, build, 0x64df4a0, 0x64df4a0,
        0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0, drop,
        0x63f0a50, drop, 0x63f0a50]
    for a, read, growth, build, drop in [
        (NARROW, 0x1d77470, 0x64e67f8, 0x2da4e70, 0x277d860),
        (WIDE, 0x1d772e0, 0x64e6750, 0x2d9ebd0, 0x277b4b0)]
}
GOT = {**v.GOT, 0x64e67f8: 0x43bbe20, 0x64e6750: 0x43bbe20}
GAPS = {0x1db99f0: (491, 265), 0x1d77470: (419, 419), 0x43bbe20: (88, 100),
        0x1d75420: (207, 102), 0x2da4e70: (457, 424), 0x2d9ebd0: (457, 424)}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = SIZES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON visit_map, wrapped String to {TYPES[a]} layout ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, row_reads vote map visitor with representative wrappers",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def objects_for(first, second):
    paths = [sorted(Path(root).glob("row_reads*.row_reads.*.rcgu.o")) + sorted(Path(root).glob("row_reads.serde_core-*.rcgu.o.rcgu.o")) for root in (first, second)]
    if not (len(paths[0]) > 32):
        raise AssertionError()
    result = []
    for p, q in zip(*paths, strict=True):
        if not (p.name == q.name and not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal objects", p.name, v.sha(p.read_bytes()))
        result.append(v.state.Obj(p))
    return result


def anchors(t, frames):
    for site, dest in [(0x2944063, 0x2d58620), (0x294414e, 0x2d99320)]:
        b = t.read(site, 5)
        if not (0x2943460 <= site <= frames[0x2943460]["end"]-5):
            raise AssertionError()
        if not (b[0] == 0xe8 and site+5+v.i32(b, 1) == dest):
            raise AssertionError()
        print(hex(site), b.hex(), hex(dest))
    for site, store in [(0x27a379f, "895c0818"), (0x27a3fea, "4c897c0818")]:
        b = bytes.fromhex(store)
        if not (t.read(site, len(b)) == b):
            raise AssertionError()
        print(hex(site), store)
    for a, site, table, fmt, literal, message in [
        (NARROW, 0x1d775c4, 0x6436110, 0x26a1680, 0x9451ad, b"a nonzero u32"),
        (WIDE, 0x1d773e9, 0x6434a30, 0x26a1720, 0x94518c, b"u64"),
    ]:
        reader = EDGES[a][1]
        if not (reader <= site <= frames[reader]["end"]-7):
            raise AssertionError()
        if not (t.read(site, 3) == bytes.fromhex("488d15") and site+7+v.i32(t.read(site, 7), 3) == table):
            raise AssertionError()
        if not (t.rel[table+24] == fmt and frames[fmt]["end"] == fmt+25):
            raise AssertionError()
        b = t.read(fmt, 25)
        if not (b[:14].hex() == "488b3e488b4608488b4018488d35" and fmt+18+v.i32(b, 14) == literal):
            raise AssertionError()
        if not (b[18:] == bytes([186])+struct.pack("<I", len(message))+bytes.fromhex("ffe0")):
            raise AssertionError()
        if not (t.read(literal, len(message)) == message):
            raise AssertionError()
        print(hex(site), hex(table), hex(fmt), b.hex(), hex(literal), message)


def definition(objects, obj, sym):
    if isinstance(sym["st_shndx"], int):
        return obj, sym
    pair, = [(o, z) for o in objects for z in o.st.get_symbol_by_name(sym.name) or []
             if isinstance(z["st_shndx"], int)]
    return pair


def diagnostic(t, objects, unit, child, a):
    # Resolve both Expected::fmt slots independently of the reader comparisons.
    offset, table, message = ((0x157, 0x6436110, b"a nonzero u32") if a == NARROW
                              else (0x10c, 0x6434a30, b"u64"))
    sym, = [s for x, k, s, d in child[2] if (x, k, d) == (offset, 2, -4)]
    addr = EDGES[a][1] + offset
    if not (addr + 4 + v.i32(t.read(addr, 4), 0) == table):
        raise AssertionError()
    owner, symbol = definition(objects, unit, sym)
    j, pos, _ = owner.referent(symbol, 0)
    if not (owner.bytes(j)[pos:pos+32] == t.read(table, 32)):
        raise AssertionError()
    k, method, add = owner.relocs[j][pos+24]
    if not ((k, add) == (1, 0) and "8Expected3fmt" in method.name):
        raise AssertionError()
    (obj, fmt), = [(o, f) for o in objects for f in o.funcs if f[0] == method.name]
    (x, k, s, d), = fmt[2]
    if not ((x, k, d) == (14, 2, -4)):
        raise AssertionError()
    linked = t.read(t.rel[table+24], 25)
    if not (fmt[1][:14] == linked[:14] and fmt[1][18:] == linked[18:]):
        raise AssertionError()
    owner, symbol = definition(objects, obj, s)
    j, pos, _ = owner.referent(symbol, 0)
    if not (owner.bytes(j)[pos:pos+len(message)] == message):
        raise AssertionError()
    print("source formatter", method.name, fmt[1].hex(), message)


def plain_control(directory, body):
    root = Path(directory)/"x86_64-unknown-linux-gnu/release/deps"
    objects = [v.state.Obj(p) for p in sorted(root.glob("row_reads-*.row_reads.*.rcgu.o"))]
    fn, = [f for obj in objects for f in obj.funcs if len(f[1]) == 804
           and all(word in f[0] for word in ("4Rows", "visit_map", "serde_json", "11Unvalidated"))]
    if not (fn[1] == body and "NonZero" not in fn[0]):
        raise AssertionError()
    name = fn[2][1][2].name
    reader, = [f for obj in objects for f in obj.funcs if f[0] == name]
    if not ("PrimitiveVisitor" in name and len(reader[1]) == 387):
        raise AssertionError()
    print("plain u32 same visitor, rejected reader", v.sha(body), name, len(reader[1]), v.sha(reader[1]))


def main(first, second, plain):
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
        (obj, fn), = [(o, f) for o in objects for f in o.funcs
                   if all(word in f[0] for word in ("4Rows", "11Unvalidated", "visit_map", "serde_json", "6String"))
                   and ("NonZero" in f[0]) == (a == NARROW)]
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
                owner = None
                if dest == 0x64229e8:
                    owner, = [o for o in objects for z in o.st.get_symbol_by_name(label) or []
                              if z["st_shndx"] != "SHN_UNDEF"]
                m.data(t, obj, s, dest, owner)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                if not (any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)):
                    raise AssertionError()
            if resolved in GAPS:
                if not (len(helpers) == 1 and helpers[0][1:] == (*GAPS[resolved], False)):
                    raise AssertionError()
            elif resolved in (0x635de30, 0x1681da0):
                if not (("_rjem_sdallocx" if resolved == 0x635de30 else "panic_const_add_overflow") in label):
                    raise AssertionError()
            elif resolved in frames:
                if not (helpers and all(h[-1] for h in helpers)):
                    raise AssertionError((hex(resolved), helpers))
            if resolved in (0x1d77470, 0x1d772e0):
                if not (("NonZeroVisitor" if a == NARROW else "PrimitiveVisitor") in label):
                    raise AssertionError()
                (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
                diagnostic(t, objects, unit, child, a)
                if a == NARROW:
                    plain_control(plain, code)
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                if not (result["relocation_qualified"] == (a == WIDE)):
                    raise AssertionError()
                witnesses[resolved] = dict(start=resolved, symbol=label, comparison=result, relocations=fields2,
                    source_body_sha256=v.sha(child[1]), target_body_sha256=v.sha(raw))
                print("reader", hex(resolved), len(child[1]), result["raw_equal_bytes"],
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
        other = WIDE if a == NARROW else NARROW
        for j in (1, 2, 5, 14, 16):
            x = fields[j][0]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, x, EDGES[other][j]-a-x-4)
            if not (v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)):
                raise AssertionError()
            print("rejected sibling", hex(a+x), hex(EDGES[other][j]))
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
    main(*sys.argv[1:4])
