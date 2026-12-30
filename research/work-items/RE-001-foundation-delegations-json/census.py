"""Compare Delegations JSON map visitors and reject the wrong nested map bindings."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-delegations-json-"
spec = importlib.util.spec_from_file_location(
    "maps", ROOT / "research/work-items/RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v

VISITOR = 0x279d230
VALIDATOR = 0x27bf040
SIZES = {VISITOR: 1002}
CASES = [VISITOR]
CALLS = {VISITOR: [(0x2d99a30, 0x2d99c65)]}
EDGES = {VISITOR: [
    0x1db9350, 0x285f6c0, 0x2d6ea20, 0x64e6748, 0x1d75420, 0x64df4a0, 0x2470ac0,
    0x64df4a0, 0x2da69a0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520,
    0x277a530, 0x64df4c0, 0x2303500, 0x64df4a0, 0x63f0a50, 0x64df4c0,
    0x277b170, 0x63f0a50, 0x64df4c0]}
GOT = {**v.GOT, 0x64e6748: 0x43bbe90}
GAPS = {0x285f6c0: (209, 206), 0x2d6ea20: (2312, 1739), 0x1d75420: (207, 102),
        0x2da69a0: (571, 587), 0x2303500: (44, 44), 0x2470ac0: (845, 845)}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = SIZES[a]
        assert row["start"] == a and row["end"] == a + size
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON visit_map, user_to_delegations, H160 to nested map ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, SmallMap delegation visitor with representative wrappers",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def objects_for(first, second):
    objects = []
    for i in range(6):
        p, = Path(first).glob(f"map_rows_bin.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
        q = Path(second)/p.name
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print("equal objects", i, v.sha(p.read_bytes()), flush=True)
        objects.append(v.state.Obj(p))
    return objects


def visitor(objects, marker):
    pair, = [(o, f) for o in objects for f in o.funcs if all(x in f[0] for x in
             ("MapVisitor", "visit_map", "StrRead", "4User", marker))]
    return pair


def anchors(t, frames):
    for base, site, dest in [
        (0x1efb210, 0x1efb5fb, 0x2d99a30), (0x1efb210, 0x1efb772, 0x2d99a30),
        (0x1efb210, 0x1efb65e, 0x2d85f70), (0x1efb210, 0x1efbb94, 0x2d85f70),
        (0x2d85f70, 0x2d861a5, VALIDATOR), (0x285f6c0, 0x285f765, 0x26fa2a0),
        (0x2d6ea20, 0x2d6eb11, 0x27db110), (0x2d6ea20, 0x2d6ec55, 0x27bb720),
        (0x27db110, 0x27db1b1, 0x1dd27b0), (0x1dd27b0, 0x1dd2a1c, 0x1f65760),
        (0x27bb720, 0x27bb82a, 0x1dbcfb0), (0x1dbcfb0, 0x1dbd040, 0x1f65760),
        (VALIDATOR, 0x27bf10d, 0x285f6c0), (VALIDATOR, 0x27bf145, 0x1dbdec0),
        (0x1dbdec0, 0x1dbdf57, 0x1f6bc20),
    ]:
        b = t.read(site, 5)
        assert base <= site <= frames[base]["end"]-5 and dest in frames
        assert b[0] == 0xe8 and site+5+v.i32(b, 1) == dest
        print(hex(site), b.hex(), hex(dest), flush=True)
    for site, dest, literal in [
        (0x1efb92e, 0x5d39bd, b"user_to_delegationsstruct Delegations with 2 elements"),
        (0x1efbffb, 0x5d39bd, b"user_to_delegations"),
        (0x1efbc1e, 0x5d3582, b"validator_to_state"),
        (0x1efbf7a, 0x5d3582, b"validator_to_state"),
    ]:
        b = t.read(site, 7)
        assert b[1] == 0x8d and b[2] & 0xc7 == 5 and site+7+v.i32(b, 3) == dest
        assert t.read(dest, len(literal)) == literal
        print(hex(site), b.hex(), hex(dest), literal, flush=True)
    assert t.read(0x285f751, 9).hex() == "48c744241814000000"


def nested(t, objects, witnesses):
    assert t.read(0x1f65a2f, 8) + t.read(0x1f65a3f, 4) == b"locked_until"
    assert t.read(0x1f65a55, 2) + t.read(0x1f65a5f, 1) == b"wei"
    assert t.read(0x1f65af3, 7).hex() == "3c770f94c13c74"
    assert t.rel[0x6421f58] == 0x5d393f
    assert t.read(0x5d393f, 33) == b"struct Delegation with 2 elements"
    record = None
    for start, tag in [(0x1dd27b0, "next_element_seed"), (0x1dbcfb0, "next_value_seed"),
                       (0x1f65760, "deserialize_struct")]:
        n = t.fde[start]-start
        (obj, f), = [(o, f) for o in objects for f in o.funcs if len(f[1]) == n
                     and tag in f[0] and "10Delegation" in f[0] and "StrRead" in f[0]]
        raw = t.read(start, n)
        fields = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in f[2]]
        stats = v.compare(f[1], raw, fields)
        assert stats["relocation_qualified"]
        if start != 0x1f65760:
            name, = [sym.name for x, k, sym, d in f[2] if k == 4 and
                     start+x-d+v.i32(raw, x) == 0x1f65760]
            assert record is None or record == name
            record = name
        else:
            assert f[0] == record
            slots = [sym for x, k, sym, d in f[2] if k == 2 and start+x-d+v.i32(raw, x) == 0x6421f58]
            assert len(slots) == 2
            for sym in slots:
                j, pos, _ = obj.referent(sym, 0)
                assert obj.bytes(j)[pos:pos+16] == struct.pack("<QQ", 0, 33)
                kind, ref, add = obj.relocs[j][pos]
                assert (kind, add) == (1, 0)
                sub, off, _ = obj.referent(ref, 0)
                assert obj.bytes(sub)[off:off+33] == t.read(0x5d393f, 33)
        witnesses[start] = dict(start=start, symbol=f[0], comparison=stats, relocations=fields,
            source_body_sha256=v.sha(f[1]), target_body_sha256=v.sha(raw))
        print("nested", hex(start), stats["raw_equal_bytes"], n, f[0], flush=True)


def validator_control(t, objects):
    _, (_, code, fields, _, _) = visitor(objects, "5Entry")
    assert len(code) == t.fde[VALIDATOR]-VALIDATOR == 794
    target = t.read(VALIDATOR, len(code))
    rels = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in fields]
    result = v.compare(code, target, rels)
    offsets = result["non_relocation_difference_offsets"]
    assert not result["relocation_qualified"] and len(offsets) == 21
    assert {(code[i], target[i]) for i in offsets} == {(32, 8), (8, 16), (16, 24), (24, 32)}
    print("rejected ValidatorState stack offsets", v.sha(code), offsets, flush=True)


def main(first, second):
    assert __debug__ and len({Path(x).resolve() for x in (first, second)}) == 2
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
    objects = objects_for(first, second)
    anchors(t, frames)
    validator_control(t, objects)
    records, bodies, bindings = [], b"", {}
    witnesses = {}
    nested(t, objects, witnesses)
    for a in CASES:
        edges = EDGES[a]
        obj, fn = visitor(objects, "10Delegation")
        name, code, fields, _, _ = fn
        n = len(code)
        assert n == SIZES[a]
        for caller, site in CALLS[a]:
            assert caller <= site <= frames[caller]["end"]-5
            b = t.read(site, 5)
            assert b[0] == 0xe8 and site+5+v.i32(b, 1) == a
            print(hex(caller), hex(site), b.hex(), hex(a), flush=True)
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
                owner = None
                if dest == 0x64229e8:
                    owner, = [o for o in objects for z in o.st.get_symbol_by_name(label) or []
                              if z["st_shndx"] != "SHN_UNDEF"]
                m.data(t, obj, s, dest, owner)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                assert any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)
            if resolved in GAPS:
                assert len(helpers) == 1 and helpers[0][1:] == (*GAPS[resolved], False)
            elif resolved in (0x635de30, 0x1681da0, 0x1680cab):
                assert {0x635de30: "_rjem_sdallocx", 0x1681da0: "panic_const_add_overflow",
                        0x1680cab: "panic_in_cleanup"}[resolved] in label
            elif resolved in frames:
                assert helpers and all(h[-1] for h in helpers), (hex(resolved), helpers)
            if resolved in (0x1db9350, 0x2470ac0, 0x277a530, 0x277b170, 0x2303500):
                unit = objects[helpers[0][0]]
                child, = [f for f in unit.funcs if f[0] == label.removeprefix(".text.")]
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                assert result["relocation_qualified"] == (resolved not in (0x2303500, 0x2470ac0))
                witnesses[resolved] = dict(start=resolved, symbol=label, comparison=result, relocations=fields2,
                    source_body_sha256=v.sha(child[1]), target_body_sha256=v.sha(raw))
                print("helper", hex(resolved), len(child[1]), result["raw_equal_bytes"],
                      "unmasked differences", len(result["non_relocation_difference_offsets"]), flush=True)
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
        assert exact == [a], (same_layout, exact)
        assert same_layout == [a]
        print("unique layout and destinations", hex(a), flush=True)
        for j, alternate in [(2, 0x1dbdec0), (8, 0x2da9a70), (14, 0x2303500), (16, 0x277a530)]:
            x = fields[j][0]
            wrong = bytearray(target)
            struct.pack_into("<i", wrong, x, alternate-a-x-4)
            assert v.compare(code, wrong, rels)["relocation_qualified"] and not matches(wrong)
            print("rejected sibling", hex(a+x), hex(alternate), flush=True)
        for i in range(8*n):
            bad = bytearray(target)
            bad[i//8] ^= 1 << (i%8)
            assert not matches(bad)
        stats = v.compare(code, target, rels)
        assert stats["relocation_qualified"]
        print("Rejected alternate edge, shift, length +/-1 and", 8*n, "bit flips", stats, flush=True)
        records.append(dict(start=a, end=a+n, frame=frames[a], callers=CALLS[a], symbol=name,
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
    main(*sys.argv[1:3])
