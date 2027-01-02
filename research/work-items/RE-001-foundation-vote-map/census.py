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
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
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
        if not (caller <= site <= frames[caller]["end"]-5 and callee in frames):
            raise AssertionError()
        raw = t.read(site, 5)
        if not (raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee):
            raise AssertionError()
        print(hex(caller), hex(site), raw.hex(), hex(callee))
    for site in (0x1b90916, 0x1ee65e1):
        raw = t.read(site, 7)
        dest = site+7+v.i32(raw, 3)
        expected = b"prune_bucket_guardat2activehcstruct ValidatorL1VoteTracker with 4 elements"
        if not (raw[1] == 0x8d and raw[2] & 0xc7 == 5 and t.read(dest, len(expected)) == expected):
            raise AssertionError()
        print(hex(site), raw.hex(), hex(dest), expected)
    if not (t.read(0x27c6676, 11) == bytes.fromhex("b91500000041b907000000")):
        raise AssertionError()
    if not (t.read(0x27c65bd, 4) == struct.pack("<I", (1 << 20)//304)):
        raise AssertionError()


def data(t, objects, obj, sym, dest):
    if dest == 0x5f7454:
        return m.data(t, obj, sym, dest, None)
    (owner, symbol), = [(o, u) for o in objects for u in o.st.get_symbol_by_name(sym.name) or []
                        if u["st_shndx"] != "SHN_UNDEF"]
    j, pos, _ = owner.referent(symbol, 0)
    raw = owner.bytes(j)[pos:]
    if dest == 0x5ffc5b:
        if not (raw == t.read(dest, 21) == b"ValidatorL1VoteAction"):
            raise AssertionError()
        return
    if not (dest == 0x64400b8 and raw == t.read(dest, 112) == struct.pack("<QQ", 0, 1)*7):
        raise AssertionError()
    for i, key in enumerate(b"DQCPGOE"):
        kind, literal, add = owner.relocs[j][pos+i*16]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        index, start, _ = owner.referent(literal, 0)
        ptr = t.rel[dest+i*16]
        if not (owner.bytes(index)[start:start+1] == t.read(ptr, 1) == bytes([key])):
            raise AssertionError()
        print("variant", i, hex(ptr), chr(key))


def visitor(objects, codec):
    pair, = [(o, f) for o in objects for f in o.funcs
             if all(word in f[0] for word in ("MapVisitor", "visit_map", "ValidatorL1VoteAction", "ActionTracker"))
             and ("StrRead" in f[0]) == (codec == "JSON")]
    if not (("rmp_serde" if codec == "MessagePack" else "serde_json") in pair[1][0]):
        raise AssertionError()
    return pair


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
    _, other = visitor(objects, "JSON")
    a = 0x27abc30
    if not (len(other[1]) == frames[a]["end"] - a == 941):
        raise AssertionError()
    rel = [dict(offset=x, width=4, kind=k, addend=d) for x, k, _, d in other[2]]
    raw = t.read(a, 941)
    negative = v.compare(other[1], raw, rel)
    if not (not negative["relocation_qualified"] and len(negative["non_relocation_difference_offsets"]) == 231):
        raise AssertionError()
    print("JSON rejected", hex(a), v.sha(other[1]), v.sha(raw), negative)
    trace(t, frames)
    records, bodies, bindings = [], b"", {}
    witnesses = {}
    for a in PLAN:
        marker, caller, site, edges = PLAN[a]
        obj, fn = visitor(objects, marker)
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
            if dest == 0x64df508:
                if not (k == 9 and label == "memcpy"):
                    raise AssertionError()
            elif k == 9:
                resolved = t.rel[dest]
                if not (resolved == GOT[dest] and resolved in frames):
                    raise AssertionError()
            elif dest == 0x63f0a50:
                if not (label == "_Unwind_Resume"):
                    raise AssertionError()
            elif dest not in frames:
                if not (k == 2):
                    raise AssertionError()
                data(t, objects, obj, s, dest)
            # Local section symbols cannot bind to same-named definitions in other CGUs.
            helpers = m.child(t, objects, label, resolved) if resolved in frames else []
            if s["st_shndx"] != "SHN_UNDEF" and resolved in frames:
                helpers = [h for h in helpers if objects[h[0]] is obj]
                if not (any(f[3] == s["st_shndx"] and f[0] == label.removeprefix(".text.") for f in obj.funcs)):
                    raise AssertionError()
            if resolved in (0x17b3da0, 0x1c23560, 0x43bd0f0, 0x23114c0, 0x18bdb30, 0x2777740, 0x2779870, 0x22fea60):
                if not (helpers and all(row[-1] for row in helpers)):
                    raise AssertionError((hex(dest), helpers))
            elif k == 4 and dest in frames:
                lengths = {0x2dacaf0: (1024, 572), 0x2783150: (692, 82), 0x230e990: (202, 332)}
                if not (len(helpers) == 1 and helpers[0][1:] == (*lengths[dest], False)):
                    raise AssertionError()
            if resolved in (0x17b3da0, 0x1c23560):
                (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
                counts, errors, _ = v.state.operand_check(t, unit, child, resolved)
                if not (not errors):
                    raise AssertionError()
                cfi_hex, table_hex = v.unwind(unit, child, t, frames[resolved])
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
        if not (exact == same_layout == [a]):
            raise AssertionError()
        print("same layout", [hex(p) for p in same_layout], "with all destinations", [hex(p) for p in exact])
        x = fields[7][0]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x2da7d40-a-x-4)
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
    info = json.dumps(dict(target_sha256=v.SHA, records=records, witnesses=list(witnesses.values())), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        if not ((PACKET/name).read_bytes() == b):
            raise AssertionError()
        print(name, v.sha(b))


if __name__ == "__main__":
    main(*sys.argv[1:3])
