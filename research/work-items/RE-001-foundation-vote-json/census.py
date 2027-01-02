"""Check the vote tracker JSON visitor and the value destructor from separate builds."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-vote-json-"
spec = importlib.util.spec_from_file_location(
    "votes", ROOT / "research/work-items/RE-001-foundation-vote-map/census.py")
votes = importlib.util.module_from_spec(spec)
spec.loader.exec_module(votes)
v, m = votes.v, votes.m
spec = importlib.util.spec_from_file_location(
    "value_drop", ROOT / "research/work-items/RE-001-foundation-vote-value/census.py")
value_drop = importlib.util.module_from_spec(spec)
spec.loader.exec_module(value_drop)

DROP, JSON = 0x230e990, 0x27abc30
SIZES = {DROP: 332, JSON: 941}
LABELS = {
    DROP: "core::ptr::drop_in_place of 128-byte vote value layout (0x230e990)",
    JSON: "L1Map JSON MapVisitor::visit_map, ValidatorL1VoteAction to ActionTracker (0x27abc30)",
}
CALLS = {DROP: [(JSON, 0x27abec2), (JSON, 0x27abf6c), (0x27c65a0, 0x27c6a22)],
         JSON: [(0x2d60af0, 0x2d60d25)]}
EDGES = {
    DROP: [0x64df4a0, 0x2478840, 0x24af0b0, 0x24af0b0, 0x64df4a0, 0x2474d20,
           0x64df4a0, 0x24af0b0, 0x64df4a0, 0x64df4c0, 0x230e6b0, 0x63f0a50, 0x64df4c0],
    JSON: [0x64df508, 0x1db9350, 0x2944ea0, 0x1dbac10, 0x64e6888, 0x2dacaf0,
           0x2783150, 0x23114c0, DROP, 0x64df4a0, 0x5f7454, 0x2e322d0, 0x2777740,
           0x64df4c0, 0x2783150, 0x64df4c0, 0x2779870, 0x64df4c0, DROP,
           0x64df4c0, 0x22fea60, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0],
}
CASES = sorted(EDGES)


# Negative controls retained even when another build supplies a matching body.
GAPS = {0x2478840: (194, 206), 0x2474d20: (845, 845), 0x2dacaf0: (1024, 572),
        0x2783150: (694, 82), DROP: (202, 332)}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = SIZES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=LABELS[a], dependency="rust-core" if a == DROP else None,
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, map visitor or node115-base drop with layout stand-ins",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def drop_objects(first, second):
    result = []
    for i in range(5):
        pattern = f"drop/testmaps.testmaps.*-cgu.{i}.rcgu.o"
        (p,), (q,) = [list(Path(root).glob(pattern)) for root in (first, second)]
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print("equal drop objects", i, v.sha(p.read_bytes()))
        result.append(v.state.Obj(p))
    return result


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
        for sec, slot, kind, name in [(".rela.plt", 0x63f0a56 + v.i32(t.read(0x63f0a50, 6), 2), 7, "_Unwind_Resume"),
                                      (".rela.dyn", 0x64df508, 6, "memcpy")]:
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
    # The external state crate instantiates vector growth.
    p, q = [next(Path(root).glob("map_rows_bin.alt_state_decode-*.alt_state_decode.*-cgu.0.rcgu.o.rcgu.o"))
            for root in (first, second)]
    if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
        raise AssertionError()
    print("equal state objects", v.sha(p.read_bytes()))
    objects.append(v.state.Obj(p))
    _, other = votes.visitor(objects, "MessagePack")
    if not (other[1] == (votes.PACKET/"bodies.bin").read_bytes()):
        raise AssertionError()
    print("MessagePack control", v.sha(other[1]))
    votes.trace(t, frames)
    if not (t.read(0x27abdb8, 8) == bytes.fromhex("488b9c24f0000000")):
        raise AssertionError()
    if not (t.read(0x27abeb4, 14) == bytes.fromhex("498dbeb00000004d8da630010000")):
        raise AssertionError()
    records, bodies, bindings = [], b"", {}
    witnesses = {}
    units = {JSON: objects, DROP: drop_objects(first, second)}
    for a in CASES:
        objects = units[a]
        edges = EDGES[a]
        if a == JSON:
            obj, fn = votes.visitor(objects, "JSON")
        else:
            obj = objects[4]
            fn, = [f for f in obj.funcs if "6Record" in f[0] and "drop_in_place" in f[0]]
            if not (v.sha(fn[1]) == "95ce3ab40c2064f5db86a0340cf08a33f137222b697fbd038d50daa824d8b3e9"):
                raise AssertionError()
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
            if dest == 0x64df508:
                if not (k == 9 and label == "memcpy"):
                    raise AssertionError()
            elif k == 9:
                resolved = t.rel[dest]
                if not (resolved == votes.GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                votes.data(t, objects, obj, s, dest)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                if not (any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)):
                    raise AssertionError()
            if resolved in GAPS:
                if not (len(helpers) == 1 and helpers[0][1:] == (*GAPS[resolved], False)):
                    raise AssertionError()
            elif resolved in (0x635de30, 0x1680cab):
                if not (("_rjem_sdallocx" if resolved == 0x635de30 else "panic_in_cleanup") in label):
                    raise AssertionError()
            elif resolved in frames:
                if not (helpers and all(h[-1] for h in helpers)):
                    raise AssertionError((hex(resolved), helpers))
            if resolved in (0x2944ea0, 0x1dbac10):
                (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
                counts, errors, _ = v.state.operand_check(t, unit, child, resolved)
                if not (not errors):
                    raise AssertionError()
                if not (child[4] == 0 and frames[resolved]["end"] == resolved + len(child[1])):
                    raise AssertionError()
                elf = v.ELFFile(unit.st.stream)
                sym, = elf.get_section_by_name(".symtab").get_symbol_by_name(label)
                cfi_hex, table_hex = value_drop.unwind(
                    elf, sym, elf.get_section(child[3]), t.raw, frames[resolved])
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                if not (result["relocation_qualified"]):
                    raise AssertionError()
                witnesses[resolved] = dict(start=resolved, symbol=label, cfi=cfi_hex, lsda=table_hex,
                    comparison=result, relocations=fields2, counts=counts,
                    source_body_sha256=v.sha(child[1]), target_body_sha256=v.sha(raw))
                print("witness", hex(resolved), counts, result["raw_equal_bytes"], len(raw))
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
        if not (sorted(same_layout) == ([DROP, 0x5955560] if a == DROP else [JSON])):
            raise AssertionError()
        for p in set(same_layout) - set(exact):
            changed = [(hex(x), hex(d), hex(actual)) for (x, *_), d in zip(fields, edges, strict=True)
                       if (actual := p+x+4+v.i32(t.read(p+x, 4), 0)) != d]
            print("rejected peer", hex(p), changed)
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact])
        x = fields[5 if a == JSON else 10][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, (0x2da7d40 if a == JSON else 0x24aa710)-a-x-4)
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
