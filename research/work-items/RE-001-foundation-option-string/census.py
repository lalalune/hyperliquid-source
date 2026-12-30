"""Check the optional string map visitors and their uncredited twins, their callers and the bodies behind their relocations."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-option-string-"
spec = importlib.util.spec_from_file_location(
    "value", ROOT / "research/work-items/RE-001-foundation-value-json/census.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

# Codec, caller FDE, call site and ordered ELF destinations.
PLAN = {
    0x278aeb0: ("MessagePack", 0x1c00700, 0x1c00835, [
        0x64df480, 0x5f174d, 0x17cdd10, 0x17bbb80, 0x64e6528, 0x2dacee0, 0x64df4a0,
        0x64df4a0, 0x64df4a0, 0x5f7454, 0x18bdb30, 0x64df498, 0x277c0d0, 0x277d7d0,
        0x63f0a50, 0x64df4a0, 0x277d7d0, 0x63f0a50, 0x277d7d0, 0x63f0a50]),
    0x278dc20: ("Content JSON", 0x1fbd640, 0x1fbd7c7, [
        0x64df480, 0x64df498, 0x21e3330, 0x64e6528, 0x64df4a0, 0x64df4a0, 0x2dacee0,
        0x5f7454, 0x2e322d0, 0x277c0d0, 0x277d7d0, 0x63f0a50, 0x277d7d0, 0x63f0a50]),
    0x279af40: ("Content MessagePack", 0x1fc0070, 0x1fc01b6, [
        0x64df480, 0x64df498, 0x21e36b0, 0x64e6528, 0x64df4a0, 0x64df4a0, 0x2dacee0,
        0x5f7454, 0x18bdb30, 0x277c0d0, 0x277d7d0, 0x63f0a50, 0x277d7d0, 0x63f0a50]),
    0x27be340: ("JSON", 0x2d67a00, 0x2d67c35, [
        0x1db99f0, 0x22a5e00, 0x64e6528, 0x1d75420, 0x64df4a0, 0x2dacee0, 0x64df4a0,
        0x64df4a0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x277c0d0,
        0x277d7d0, 0x63f0a50, 0x64df4a0, 0x277d7d0, 0x63f0a50, 0x277d7d0, 0x63f0a50]),
}
CASES = sorted(PLAN)
GOT = {**v.GOT, 0x64df480: 0x6355830, 0x64e6528: 0x43bc3d0, 0x64df498: 0x141e264}
TWINS = {0x278aeb0: 0x27b79b0, 0x278dc20: 0x27a77a0, 0x279af40: 0x2795040, 0x27be340: 0x27b39f0}


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size, label = [983, 678, 680, 975][i], PLAN[a][0]
        assert row["start"] == a and row["end"] == a + size
        role = "L1Map MapVisitor::visit_map"
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"{role} {label}, wrapped String to optional wrapped String layout ({a:#x})",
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
        (0x2943460, 0x29437d3, 0x2d67a00), (0x2943460, 0x29439f8, 0x2d67a00),
        (0x2943460, 0x2944c13, 0x2d98c00), (0x2d98c00, 0x2d98e35, 0x27b39f0),
        (0x2871710, 0x2871862, 0x17c8b10), (0x2871710, 0x2871a77, 0x17c8b10),
        (0x17c8b10, 0x17c8b47, 0x1c00700), (0x2871710, 0x28729f8, 0x17d2aa0),
        (0x17d2aa0, 0x17d2ad7, 0x1a0d880), (0x1a0d880, 0x1a0d9b5, 0x27b79b0),
        (0x2123110, 0x2123160, 0x1fbd640), (0x2125cc0, 0x2125d03, 0x1fc0070),
        (0x1fda320, 0x1fda466, 0x2795040), (0x1fdb610, 0x1fdb797, 0x27a77a0),
    ]:
        assert caller <= site <= frames[caller]["end"]-5 and callee in frames
        raw = t.read(site, 5)
        assert raw[0] == 0xe8 and site+5+v.i32(raw, 1) == callee
        print(hex(caller), hex(site), raw.hex(), hex(callee), flush=True)

    # The two 114-arm dispatchers use signed offsets relative to each table.
    for lea, table in [(0x29435de, 0x5fe344), (0x2871742, 0x5f9150)]:
        raw = t.read(lea, 16)
        assert raw[:3] == bytes.fromhex("488d0d")
        assert lea+7+v.i32(raw, 3) == table and raw[7:] == bytes.fromhex("486304814801c8ffe0")
    for lea in (0x287e86b, 0x287f096):
        assert lea+7+v.i32(t.read(lea, 7), 3) == 0x643f1a8
    for index, name, json_arm, rmp_arm in [
        (100, b"ggg", 0x2944c0e, 0x28729e6),
        (102, b"iii", 0x29439f3, 0x2871a65),
        (109, b"ppp", 0x29437ce, 0x2871850),
    ]:
        slot = 0x643f1a8 + index*16
        assert t.read(slot+8, 8) == struct.pack("<Q", 3) and t.read(t.rel[slot], 3) == name
        for base, arm in [(0x5fe344, json_arm), (0x5f9150, rmp_arm)]:
            raw = t.read(base+index*4, 4)
            assert base+v.i32(raw, 0) == arm
            print("dispatch", name, index, hex(base), raw.hex(), hex(arm), flush=True)
        assert t.read(json_arm, 5) == bytes.fromhex("488d7c2408")
        head = t.read(rmp_arm, 18)
        assert head[:3] == bytes.fromhex("488d15") and rmp_arm+7+v.i32(head, 3) == 0x5ef102
        assert head[7:] == bytes.fromhex("4889e7b90e0000004c89f6") and t.read(0x5ef102, 14) == b"UnvalidatedMap"
    for site, tag in [(0x294380a, 0x81), (0x2943a2f, 0x7a), (0x2944d96, 0x78)]:
        assert t.read(site, 5) == b"\xb9"+struct.pack("<I", tag)
        print(hex(site), "ecx", hex(tag), flush=True)
    assert t.read(0x278af88, 5) == bytes.fromhex("b90b000000")
    for site in (0x278aeca, 0x278dc46, 0x279af66):
        assert t.read(site+3, 4) == struct.pack("<I", (1 << 20)//48)
    for site in (0x278b1a0, 0x278ddc0, 0x279b0e0, 0x27be600):
        assert t.read(site, 4) == bytes.fromhex("4983c630")


def data(t, objects, obj, sym, dest):
    if dest == 0x5f7454:
        return m.data(t, obj, sym, dest, None)
    (owner, symbol), = [(o, u) for o in objects for u in o.st.get_symbol_by_name(sym.name) or []
                        if u["st_shndx"] != "SHN_UNDEF"]
    if dest == 0x64229e8:
        return v.check_data(t, owner, None, symbol, dest)
    assert dest == 0x5f174d
    j, pos, _ = owner.referent(symbol, 0)
    assert owner.bytes(j)[pos:pos+11] == t.read(dest, 11) == b"Unvalidated"


def visitor(objects, codec):
    words = ["Unvalidated", "Coin", "Option", "MapVisitor", "visit_map",
             "rmp_serde" if "MessagePack" in codec else "serde_json",
             "MapDeserializer" if "Content" in codec else "MapAccess"]
    pair, = [(o, f) for o in objects for f in o.funcs if all(w in f[0] for w in words)]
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
    assert len(controls) == 8
    for units, collection, codec, size, a in [
        (8, controls, "MessagePack", 993, 0x278aeb0),
        (8, controls, "Content JSON", 649, 0x278dc20),
        (8, controls, "Content MessagePack", 685, 0x279af40),
        (8, controls, "JSON", 968, 0x27be340),
    ]:
        _, other = visitor(collection, codec)
        n = frames[a]["end"] - a
        assert len(other[1]) == size != n
        print("extent mismatch", units, codec, hex(a), size, n,
              v.sha(other[1]), v.sha(t.read(a, n)), other[0], flush=True)
    trace(t, frames)
    records, bodies, bindings = [], b"", {}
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
            # A section relocation binds within the same object, even for identical names.
            candidates = objects if s.name else [obj]
            helpers = m.child(t, candidates, label, resolved) if resolved in frames else []
            lengths = {0x2dacee0: (431, 435), 0x2e322d0: (110, 123), 0x21e3330: (657, 443),
                       0x17cdd10: (602, 697), 0x17bbb80: (298, 355), 0x1db99f0: (439, 265),
                       0x22a5e00: (370, 354), 0x1d75420: (207, 102)}
            if resolved in lengths:
                assert len(helpers) == 1 and helpers[0][1:] == (*lengths[resolved], False)
            elif (k == 4 and dest in frames) or resolved == 0x43bc3d0:
                assert helpers and all(row[-1] for row in helpers), (hex(dest), helpers)
            if dest in (0x277c0d0, 0x277d7d0):
                assert not s.name and label.startswith(".text.") and "drop_in_place" in label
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
        p = TWINS[a]
        assert exact == [a] and sorted(same_layout) == sorted([a, p])
        other = [p+x+4+v.i32(t.read(p+x, 4), 0) for x, *_ in fields]
        diffs = {d: e for d, e in zip(edges, other, strict=True) if d != e}
        expected = {0x2dacee0: 0x2da67e0, 0x64e6528: 0x64e6670}
        if a == 0x27be340:
            expected[0x22a5e00] = 0x22a7380
        assert diffs == expected and t.rel[0x64e6670] == GOT[0x64e6528]
        print("rejected twin", hex(p), [hex(d) for d in other], flush=True)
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
    info = json.dumps(dict(target_sha256=v.SHA, records=records), indent=2)+"\n"
    for name, b in [("census.json", info.encode()), ("bodies.bin", bodies)]:
        if "--write" in sys.argv:
            (PACKET/name).write_bytes(b)
        assert (PACKET/name).read_bytes() == b
        print(name, v.sha(b), flush=True)


if __name__ == "__main__":
    main(*sys.argv[1:4])
