"""Check the spot_to_range map visitors, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-spot-range-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x27b7180: ("MessagePack", 0x1923450, 0x1923585, [
        0x64df480, 0x45a114, 0x17d0760, 0x1bba6d0, 0x64e6930, 0x2da7d40, 0x641ccb0,
        0x64df4a0, 0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df498, 0x64df4a0,
        0x2777c60, 0x63f0a50, 0x2777c60, 0x63f0a50]),
    0x27be710: ("JSON", 0x2d88950, 0x2d88b85, [
        0x1db9350, 0x1dbe640, 0x22a83b0, 0x64e6930, 0x1d75420, 0x64df4a0, 0x64df4a0,
        0x2da7d40, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0,
        0x2777c60, 0x63f0a50, 0x2777c60, 0x63f0a50]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e6930: 0x43bbc60, 0x64df498: 0x141e264}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = [1028, 768][i], PLAN[a][0]
        assert row["start"] == a and row["end"] == a + size
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map {label} MapVisitor::visit_map, Spot to Option<Range> ({a:#x})",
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
        (0x1a5d780, 0x1a5da73, 0x1923450), (0x1a5d780, 0x1a5e019, 0x1923450),
        (0x1eeb790, 0x1eebb21, 0x2d88950), (0x1eeb790, 0x1eebc5c, 0x2d88950),
        (0x27b7180, 0x27b7322, 0x1bba6d0), (0x27be710, 0x27be83d, 0x22a83b0),
        (0x22a83b0, 0x22a84b8, 0x1f88db0),
        (0x27b7180, 0x27b73d0, 0x2da7d40), (0x27be710, 0x27be950, 0x2da7d40),
    ]:
        assert caller <= site <= frames[caller]["end"]-5 and callee in frames
        raw = t.read(site, 5)
        assert raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee
        print(hex(caller), hex(site), raw.hex(), hex(callee), flush=True)

    def lea(site, dest, expected):
        raw = t.read(site, 7)
        assert raw[:2] == bytes.fromhex("488d") and raw[2] & 0xc7 == 5
        assert site+7+v.i32(raw, 3) == dest
        assert t.read(dest, len(expected)) == expected
        print(hex(site), raw.hex(), hex(dest), expected, flush=True)

    for site in (0x1a5e53c, 0x1a5ecfa):
        lea(site, 0x5c9b02, b"spot_to_range")
    for site in (0x1eebf29, 0x1eeca6b):
        lea(site, 0x5d318c, b"spot_to_range")
    assert t.read(0x27b724c, 5) == bytes.fromhex("b904000000")
    lea(0x27b7257, 0x45a114, b"Spot")
    lea(0x22a849a, 0x616ac2, b"Range")
    assert t.read(0x22a84ad, 5) == bytes.fromhex("b905000000")
    lea(0x1bbb7cb, 0x641d260, b"")
    assert t.rel[0x641d260] == 0x5c952c and t.read(0x5c952c, 28) == b"struct Range with 2 elements"
    for i, (name, rmp, js, addr) in enumerate([
        (b"order_sz", 0x1bbb25b, 0x1f88e7e, 0x459b60),
        (b"points", 0x1bbb51e, 0x1f8933b, 0x5c9526),
    ]):
        lea(rmp, addr, name)
        lea(js, js+7+v.i32(t.read(js, 7), 3), name)
        slot = 0x6451008 + i*16
        assert t.read(t.rel[slot], len(name)) == name
        assert int.from_bytes(t.read(slot+8, 8), "little") == len(name)


def data(t, objects, obj, sym, dest):
    if dest == 0x5f7454:
        return m.data(t, obj, sym, dest, None)
    (owner, symbol), = [(o, u) for o in objects for u in o.st.get_symbol_by_name(sym.name) or []
                        if u["st_shndx"] != "SHN_UNDEF"]
    if dest == 0x64229e8:
        return v.check_data(t, owner, None, symbol, dest)
    j, pos, _ = owner.referent(symbol, 0)
    if dest == 0x45a114:
        assert owner.bytes(j)[pos:pos+4] == t.read(dest, 4) == b"Spot"
        return
    assert dest == 0x641ccb0
    assert owner.bytes(j)[pos:pos+24] == t.read(dest, 24) == struct.pack("<QQQ", 0, 27, 37)
    kind, literal, add = owner.relocs[j][pos]
    assert (kind, add) == (1, 0)
    index, start, _ = owner.referent(literal, 0)
    assert owner.bytes(index)[start:start+27] == t.read(t.rel[dest], 27) == b"failed to fill whole buffer"


def visitor(objects, codec):
    pair, = [(o, f) for o in objects for f in o.funcs
             if all(word in f[0] for word in ("MapVisitor", "visit_map", "Spot", "Option", "Range"))
             and ("StrRead" in f[0]) == (codec == "JSON")]
    assert ("rmp_serde" if codec == "MessagePack" else "serde_json") in pair[1][0]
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
    for i in range(4):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print("equal objects", i, v.sha(p.read_bytes()), flush=True)
        objects.append(v.state.Obj(p))
    controls = [v.state.Obj(path) for path in sorted(Path(control).glob(
        "map_rows_bin.map_rows.map_rows.*-cgu.*.rcgu.o.rcgu.o"))]
    assert len(controls) == 6
    for units, collection, codec, size, a in [
        (6, controls, "JSON", 790, 0x27be710),
        (6, controls, "MessagePack", 1055, 0x27b7180),
    ]:
        _, other = visitor(collection, codec)
        n = frames[a]["end"] - a
        assert len(other[1]) == size != n
        print("extent mismatch", units, codec, hex(a), size, n,
              v.sha(other[1]), v.sha(t.read(a, n)), other[0], flush=True)
    trace(t, frames)
    records, bodies, bindings = [], b"", {}
    witnesses = {}
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = visitor(objects, marker)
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
                data(t, objects, obj, s, dest)
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if resolved in (0x17d0760, 0x1bba6d0, 0x43bbc60, 0x2da7d40, 0x18bdb30, 0x2777c60, 0x1db9350):
                assert helpers and all(row[-1] for row in helpers), (hex(dest), helpers)
            elif k == 4 and dest in frames:
                lengths = {0x1dbe640: (175, 184), 0x22a83b0: (374, 394),
                           0x1d75420: (207, 102), 0x2e322d0: (110, 123)}
                assert len(helpers) == 1 and helpers[0][1:] == (*lengths[dest], False)
            if resolved in (0x1bba6d0, 0x2da7d40) and resolved not in witnesses:
                (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
                counts, errors, _ = v.state.operand_check(t, unit, child, resolved)
                assert not errors
                cfi_hex, table_hex = v.unwind(unit, child, t, frames[resolved])
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                assert result["relocation_qualified"]
                witnesses[resolved] = dict(start=resolved, symbol=label, cfi=cfi_hex, lsda=table_hex,
                    comparison=result, relocations=fields2, counts=counts,
                    source_body_sha256=v.sha(child[1]), target_body_sha256=v.sha(raw))
                print("witness", hex(resolved), counts, result["raw_equal_bytes"], len(raw), flush=True)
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
    info = json.dumps(dict(target_sha256=v.SHA, records=records, witnesses=list(witnesses.values())), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
