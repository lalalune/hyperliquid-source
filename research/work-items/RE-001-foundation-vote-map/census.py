"""Check the vote tracker map visitor, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-vote-map-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x27c65a0: ("MessagePack", 0x19e68f0, 0x19e6a25, [
        0x64df480, 0x64df508, 0x5ffc5b, 0x64400b8, 0x17b3da0, 0x1c23560,
        0x64e6888, 0x2dacaf0, 0x2783150, 0x23114c0, 0x230e990, 0x64df4a0,
        0x5f7454, 0x18bdb30, 0x64df498, 0x2777740, 0x64df4c0, 0x2783150,
        0x64df4c0, 0x2779870, 0x64df4c0, 0x230e990, 0x64df4c0, 0x22fea60,
        0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e6888: 0x43bd0f0, 0x64df498: 0x141e264}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = 1437, PLAN[a][0]
        assert row["start"] == a and row["end"] == a + size
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map {label} MapVisitor::visit_map, ValidatorL1VoteAction to ActionTracker ({a:#x})",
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
        (0x1b8fc60, 0x1b90268, 0x19e68f0), (0x1ee5cf0, 0x1ee61ed, 0x2d60af0),
        (0x2d60af0, 0x2d60d25, 0x27abc30), (0x27c65a0, 0x27c669a, 0x17b3da0),
        (0x27c65a0, 0x27c66f9, 0x1c23560), (0x27c65a0, 0x27c690a, 0x2dacaf0),
    ]:
        assert caller <= site <= frames[caller]["end"]-5 and callee in frames
        raw = t.read(site, 5)
        assert raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee
        print(hex(caller), hex(site), raw.hex(), hex(callee), flush=True)
    for site in (0x1b90916, 0x1ee65e1):
        raw = t.read(site, 7)
        dest = site+7+v.i32(raw, 3)
        expected = b"prune_bucket_guardat2activehcstruct ValidatorL1VoteTracker with 4 elements"
        assert raw[1] == 0x8d and raw[2] & 0xc7 == 5 and t.read(dest, len(expected)) == expected
        print(hex(site), raw.hex(), hex(dest), expected, flush=True)
    assert t.read(0x27c6676, 11) == bytes.fromhex("b91500000041b907000000")
    assert t.read(0x27c65bd, 4) == struct.pack("<I", (1 << 20)//304)


def data(t, objects, obj, sym, dest):
    if dest == 0x5f7454:
        return m.data(t, obj, sym, dest, None)
    (owner, symbol), = [(o, u) for o in objects for u in o.st.get_symbol_by_name(sym.name) or []
                        if u["st_shndx"] != "SHN_UNDEF"]
    j, pos, _ = owner.referent(symbol, 0)
    raw = owner.bytes(j)[pos:]
    if dest == 0x5ffc5b:
        assert raw == t.read(dest, 21) == b"ValidatorL1VoteAction"
        return
    assert dest == 0x64400b8 and raw == t.read(dest, 112) == struct.pack("<QQ", 0, 1)*7
    for i, key in enumerate(b"DQCPGOE"):
        kind, literal, add = owner.relocs[j][pos+i*16]
        assert (kind, add) == (1, 0)
        index, start, _ = owner.referent(literal, 0)
        ptr = t.rel[dest+i*16]
        assert owner.bytes(index)[start:start+1] == t.read(ptr, 1) == bytes([key])
        print("variant", i, hex(ptr), chr(key), flush=True)


def visitor(objects, codec):
    pair, = [(o, f) for o in objects for f in o.funcs
             if all(word in f[0] for word in ("MapVisitor", "visit_map", "ValidatorL1VoteAction", "ActionTracker"))
             and ("StrRead" in f[0]) == (codec == "JSON")]
    assert ("rmp_serde" if codec == "MessagePack" else "serde_json") in pair[1][0]
    return pair


def main(first, second):
    assert __debug__ and len({Path(x).resolve() for x in (first, second)}) == 2
    t = v.state.Target()
    assert v.sha(t.raw) == v.SHA
    print("RE-001 #3906 #115", v.SHA, "pyelftools", v.elftools.__version__, "Python", sys.version.split()[0], flush=True)
    print(v.subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip(), flush=True)
    frames = {f["start"]: f for f in v.eh_frame_records(t.raw)[1]}
    with Path("artifacts/node/115/hl-node").open("rb") as file:
        elf = v.ELFFile(file)
        for sec, slot, kind, name in [(".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64df508, 6, "memcpy")]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r["r_offset"] == slot]
            assert r["r_info_type"] == kind and r["r_addend"] == 0
            assert elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name == name
            print(hex(slot), name, kind, flush=True)
    objects = []
    for i in range(6):
        def unit(root):
            path, = Path(root).glob(f"map_rows_bin.map_rows.map_rows.*-cgu.{i}.rcgu.o.rcgu.o")
            return path
        p, q = unit(first), unit(second)
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print("equal objects", i, v.sha(p.read_bytes()), flush=True)
        objects.append(v.state.Obj(p))
    # The external state crate instantiates vector growth.
    p, q = [next(Path(root).glob("map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.0.rcgu.o.rcgu.o"))
            for root in (first, second)]
    assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
    print("equal state objects", v.sha(p.read_bytes()), flush=True)
    objects.append(v.state.Obj(p))
    _, other = visitor(objects, "JSON")
    a = 0x27abc30
    assert len(other[1]) == frames[a]["end"] - a == 941
    rel = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in other[2]]
    raw = t.read(a, 941)
    negative = v.compare(other[1], raw, rel)
    assert not negative["relocation_qualified"] and len(negative["non_relocation_difference_offsets"]) == 231
    print("JSON rejected", hex(a), v.sha(other[1]), v.sha(raw), negative, flush=True)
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
            if dest == 0x64df508:
                assert k == 9 and label == "memcpy"
            elif k == 9:
                resolved = t.rel[dest]
                assert resolved == GOT[dest] and resolved in frames
            elif dest == 0x63f0a50:
                assert label == "_Unwind_Resume"
            elif dest not in frames:
                assert k == 2
                data(t, objects, obj, s, dest)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                assert any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)
            if resolved in (0x17b3da0, 0x1c23560, 0x43bd0f0, 0x23114c0, 0x18bdb30, 0x2777740, 0x2779870, 0x22fea60):
                assert helpers and all(row[-1] for row in helpers), (hex(dest), helpers)
            elif k == 4 and dest in frames:
                lengths = {0x2dacaf0: (1024, 572), 0x2783150: (692, 82), 0x230e990: (202, 332)}
                assert len(helpers) == 1 and helpers[0][1:] == (*lengths[dest], False)
            if resolved in (0x17b3da0, 0x1c23560):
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
        x = fields[7][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x2da7d40-a-x-4)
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
    main(*sys.argv[1:3])
