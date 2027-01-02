"""Identify the token_id_to_token reader, including the usize versus u64 diagnostic."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-spot-token-json-"
spec = importlib.util.spec_from_file_location(
    "maps", ROOT / "research/work-items/RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v

VISITOR = 0x27abfe0
SIZES = {VISITOR: 655}
CASES = [VISITOR]
CALLS = {VISITOR: [(0x2d89070, 0x2d892b9)]}
EDGES = {VISITOR: [
    0x1db9350, 0x2925850, 0x1d77620, 0x64e6768, 0x1d75420, 0x64df4a0, 0x2da5930,
    0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0, 0x63f0a50]}
GOT = {**v.GOT, 0x64e6768: 0x43bbf00}
GAPS = {0x1d75420: (207, 102), 0x2da5930: (438, 432)}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = SIZES[a]
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON visit_map, token_id_to_token, H128 to usize ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, SmallMap token map visitor with representative wrappers",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)


def objects_for(first, second=None):
    objects = []
    for pattern in ("map_rows.*", "serde_core-*"):
        paths = sorted(Path(first).glob(f"map_rows_bin.{pattern}.rcgu.o.rcgu.o"))
        if not (len(paths) == (6 if pattern == "map_rows.*" else 15)):
            raise AssertionError()
        for path in paths:
            if second:
                q = Path(second)/path.name
                if not (not path.samefile(q) and path.read_bytes() == q.read_bytes()):
                    raise AssertionError()
                print("equal objects", path.name, v.sha(path.read_bytes()))
            objects.append(v.state.Obj(path))
    return objects


def visitor(objects):
    pair, = [(o, f) for o in objects for f in o.funcs
             if all(x in f[0] for x in ("MapVisitor", "visit_map", "StrRead", "7TokenId", "5Token"))]
    return pair


def anchors(t, frames):
    for base, site, kind, dest in [
        (0x1e54850, 0x1e54cd4, "0f85", 0x1e57460),
        (0x1e54850, 0x1e54d07, "0f83", 0x1e551d5),
        (0x1e54850, 0x1e551f7, "e8", 0x2d89070),
        (0x1e54850, 0x1e57460, "488d05", 0x5d24f6),
        (0x1e54850, 0x1e55f61, "488d05", 0x5d24f6),
        (0x2925850, 0x29258f8, "e8", 0x26fa2a0),
        (0x1d77620, 0x1d77729, "488d15", 0x6435570),
    ]:
        n = len(bytes.fromhex(kind))
        b = t.read(site, n+4)
        if not (base <= site <= frames[base]["end"]-len(b)):
            raise AssertionError()
        if not (b[:n].hex() == kind and site+len(b)+v.i32(b, n) == dest):
            raise AssertionError()
        print(hex(site), b.hex(), hex(dest))
    if not (t.read(0x5d24f6, 17) == b"token_id_to_token"):
        raise AssertionError()
    if not (t.read(0x1e551d5, 4).hex() == "4883fe3a"):
        raise AssertionError()
    if not (t.read(0x29258e4, 9).hex() == "48c744242010000000"):
        raise AssertionError()
    fmt = t.rel[0x6435570+24]
    if not (fmt == 0x26a1c00 and frames[fmt]["end"] == fmt+25):
        raise AssertionError()
    b = t.read(fmt, 25)
    if not (b[:14].hex() == "488b3e488b4608488b4018488d35" and fmt+18+v.i32(b, 14) == 0x94518f):
        raise AssertionError()
    if not (b[18:].hex() == "ba05000000ffe0" and t.read(0x94518f, 5) == b"usize"):
        raise AssertionError()
    print("token_id_to_token", hex(fmt), b.hex(), hex(0x94518f), "usize")


def definition(objects, obj, sym):
    if isinstance(sym["st_shndx"], int):
        return obj, sym
    pair, = [(o, z) for o in objects for z in o.st.get_symbol_by_name(sym.name) or []
             if isinstance(z["st_shndx"], int)]
    return pair


def diagnostic(t, objects, unit, child, message):
    offset, table = 0x10c, 0x6435570
    sym, = [s for x, k, s, d in child[2] if (x, k, d) == (offset, 2, -4)]
    addr = 0x1d77620 + offset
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
    if not (fmt[1][:14] == linked[:14]):
        raise AssertionError()
    if not (fmt[1][18:] == bytes([186])+struct.pack("<I", len(message))+bytes.fromhex("ffe0")):
        raise AssertionError()
    if not ((fmt[1][18:] == linked[18:]) == (message == b"usize")):
        raise AssertionError()
    owner, symbol = definition(objects, obj, s)
    j, pos, _ = owner.referent(symbol, 0)
    if not (owner.bytes(j)[pos:pos+len(message)] == message):
        raise AssertionError()
    print("source formatter", method.name, fmt[1].hex(), message)


def control(t, directory, body):
    objects = objects_for(directory)
    _, other = visitor(objects)
    if not (other[1] == body):
        raise AssertionError()
    name = other[2][2][2].name
    (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == name]
    print("u64 control with identical visitor", v.sha(body))
    diagnostic(t, objects, unit, child, b"u64")


def main(first, second, wide):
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
            if resolved in (0x1db9350, 0x2925850, 0x1d77620):
                (unit, child), = [(o, f) for o in objects for f in o.funcs if f[0] == label]
                if resolved == 0x1d77620:
                    diagnostic(t, objects, unit, child, b"usize")
                    control(t, wide, code)
                raw = t.read(resolved, len(child[1]))
                fields2 = [dict(offset=z, width=4, kind=r, addend=d) for z, r, _, d in child[2]]
                result = v.compare(child[1], raw, fields2)
                if not (result["relocation_qualified"]):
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
        for j, alternate in [(2, 0x1d772e0), (3, 0x64e67f8), (6, 0x2da4e70)]:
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
    main(*sys.argv[1:4])
