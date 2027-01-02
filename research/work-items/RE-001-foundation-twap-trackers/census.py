"""Distinguish four TWAP JSON map instances by their callers, nested arms and record readers."""
import importlib.util
import json
from pathlib import Path
import struct
import sys

ROOT = Path.cwd()
PACKET = Path(__file__).resolve().parent.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-twap-trackers-"
spec = importlib.util.spec_from_file_location(
    "maps", ROOT / "research/work-items/RE-001-foundation-map-json/census.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v


# Market, record, outer reader, parent sites, inner reader, growth slot,
# buffer cleanup, builder, row cleanup and vector cleanup.
CONTROL = 0x27cdd00
PLAN = {
    0x27a4270: ("PerpMarket", "TwapState", 0x2d66be0, (0x1f152d8, 0x1f15743),
                0x2d5a270, 0x64e6798, 0x2329540, 0x2daaa60, 0x277bbe0, 0x277cfd0),
    0x27a9270: ("SpotMarket", "TwapState", 0x2d5da80, (0x1f7b178, 0x1f7b5e3),
                0x2d76740, 0x64e6658, 0x23261c0, 0x2d9b100, 0x277c840, 0x277db00),
    0x27aa8a0: ("PerpMarket", "WaitingTwap", 0x2d5b120, (0x1f15336, 0x1f15dc0),
                0x2d93110, 0x64e6840, 0x2328670, 0x2da3ed0, 0x277bc80, 0x277d1c0),
    CONTROL: ("SpotMarket", "WaitingTwap", 0x2d7fbd0, (0x1f7b1d6, 0x1f7bc60),
              0x2d93eb0, 0x64e68c8, 0x2329a40, 0x2da5370, 0x277cb40, 0x277dbc0),
}
# Map and sequence arms, their seeds, common record, descriptor site and schedule site.
INNER = {
    0x2d5a270: (0x27bc870, 0x27f3e30, 0x1dbd5d0, 0x1dbf450, 0x1e99430, 0x1e9a0dc, 0x1e99871),
    0x2d76740: (0x27c1520, 0x27e40e0, 0x1dbbbf0, 0x1dc5250, 0x1ec88f0, 0x1ec959c, 0x1ec8d31),
    0x2d93110: (0x27c7300, 0x27ddbe0, 0x1dbce30, 0x1dc2eb0, 0x1edd2f0, 0x1edd6c7, 0x1edd63b),
    0x2d93eb0: (0x279a000, 0x27e3ec0, 0x1dba5d0, 0x1dd1c10, 0x1f1e190, 0x1f1e567, 0x1f1e4db),
}
CASES = sorted(set(PLAN) - {CONTROL})
GOT = dict(v.GOT)
EDGES = {}
for a, (_, _, _, _, reader, slot, cleanup, build, row, vector) in PLAN.items():
    GOT[slot] = 0x43bbe90
    EDGES[a] = [0x1db9350, 0x285f6c0, reader, slot, 0x1d75420, cleanup, 0x64df4a0,
                build, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0,
                0x63f0a50, row, 0x64df4c0, vector, 0x63f0a50, 0x64df4c0]


def build_delta(records, bodies_sha, census_sha):
    info, body = (str(PACKET / name) for name in ("census.json", "bodies.bin"))
    windows = []
    for i, (row, a) in enumerate(zip(records, CASES, strict=True)):
        size = 881
        if not (row["start"] == a and row["end"] == a + size):
            raise AssertionError()
        windows.append(dict(id=WINDOW_PREFIX + f"{a:x}", start=a, end=a+size,
            label=f"L1Map JSON visit_map, User to TwapId to {PLAN[a][1]}<{PLAN[a][0]}> ({a:#x})",
            component="foundation", target="node115",
            target_body_sha256=row["target_body_sha256"], evidence=info,
            source=dict(path=body, encoding="binary", offset=row["source_offset"],
                        length=size, body_sha256=row["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO, separate typed TWAP L1Map instances with common unlinked bytes",
            boundary_basis="Full #115 .text FDE, incoming edges, CFI instructions and LSDA checked",
            relocations=dict(path=info, pointer=["records", i, "relocations"])))
    return dict(evidence_sha256={info: census_sha, body: bodies_sha}, windows=windows)



def call(t, base, pc, dest):
    if not (base <= pc <= t.fde[base]-5 and dest in t.fde):
        raise AssertionError()
    b = t.read(pc, 5)
    if not (b == b"\xe8" + struct.pack("<i", dest-pc-5)):
        raise AssertionError()
    print(hex(base), hex(pc), b.hex(), "call", hex(dest))


def text(t, base, pc, slot, expected):
    if not (base <= pc <= t.fde[base]-7):
        raise AssertionError()
    b = t.read(pc, 7)
    if not (b[1] == 0x8d and b[2] & 0xc7 == 5 and pc+7+v.i32(b, 3) == slot):
        raise AssertionError()
    addr = t.rel.get(slot, slot)
    if not (t.read(addr, len(expected)) == expected):
        raise AssertionError()
    print(hex(base), hex(pc), b.hex(), hex(slot), hex(addr), expected)


def anchors(t):
    text(t, 0x1ee7330, 0x1ee81a1, 0x6421ec8, b"struct PerpDex with 4 elements")
    text(t, 0x1ee7330, 0x1ee823d, 0x5d3775, b"twap_tracker")
    for pc in (0x1ee7756, 0x1ee843d):
        call(t, 0x1ee7330, pc, 0x1f14f70)
    text(t, 0x1f2bd40, 0x1f2c08a, 0x64222d8, b"struct Exchange with 59 elements")
    text(t, 0x1d7f620, 0x1d87bda, 0x5d4950, b"spot_twap_tracker")
    for pc, reader, site in [(0x1f2be3b, 0x1d7f620, 0x1d822c0), (0x1f2cbf9, 0x1d6e140, 0x1d6e187)]:
        call(t, 0x1f2bd40, pc, reader)
        call(t, reader, site, 0x1f7ae10)
    for tracker in (0x1f14f70, 0x1f7ae10):
        text(t, tracker, tracker+0xa16, 0x6422148, b"struct TwapTracker with 3 elements")
        text(t, tracker, tracker+0x986, 0x5d3f1a, b"user_to_id_to_state")
        text(t, tracker, tracker+0x1146, 0x5d3f2d, b"user_to_id_to_waiting")
    for sched in (0x1ebc510, 0x1f1c060):
        text(t, sched, sched+0xb31, 0x6422178, b"struct TwapSchedule with 7 elements")


def nested(t, objects, a, outer):
    market, kind, parent, sites, reader = PLAN[a][:5]
    perp = market == "PerpMarket"
    state = kind == "TwapState"
    for site in sites:
        call(t, 0x1f14f70 if perp else 0x1f7ae10, site, parent)
    call(t, parent, parent+0x235, a)
    ma, seq, ms, ss, record, desc, sched = INNER[reader]
    text(t, record, desc, 0x6422118 if state else 0x6422168,
         b"struct TwapState with 7 elements" if state else b"struct WaitingTwap with 4 elements")
    call(t, record, sched, 0x1ebc510 if perp else 0x1f1c060)

    parent_fn, = [f for f in objects[3].funcs if "deserialize" in f[0]
                  and any(sym.name == outer[0] for _, _, sym, _ in f[2])]
    if not (market in parent_fn[0] and kind in parent_fn[0]):
        raise AssertionError()
    print("outer dispatcher", parent_fn[0], len(parent_fn[1]), t.fde[parent]-parent)

    # Follow the emitted references by exact symbol, including both sides
    # of the diamond. Only the two dispatchers and record may differ in size.
    def follow(fn, index, dest, tag, qualify=True):
        x, k, sym, add = fn[2][index]
        print("object edge", hex(x), k, add, tag)
        if not (k == (9 if tag == "visit_map" else 4) and add == -4 and tag in sym.name):
            raise AssertionError()
        if not (market in sym.name and kind in sym.name):
            raise AssertionError()
        child, = [f for o in objects for f in o.funcs if f[0] == sym.name]
        n = t.fde[dest]-dest
        print("child", hex(dest), child[0], len(child[1]), n)
        if qualify:
            if not (len(child[1]) == n):
                raise AssertionError()
        if len(child[1]) == n:
            raw = t.read(dest, n)
            stats = v.compare(child[1], raw, v.state.rows_for(child))
            print("source/target SHA256, raw equal, unmasked differences", v.sha(child[1]),
                  v.sha(raw), stats["raw_equal_bytes"], len(stats["non_relocation_difference_offsets"]))
            if not (stats["relocation_qualified"] == qualify):
                raise AssertionError()
        return child

    inner = follow(outer, 2, reader, "deserialize", False)
    for arm, offset, seed, index, tag, field, seed_tag in [
            (ma, 0x235, ms, 2, "visit_map", 1, "next_value_seed"),
            (seq, 0xf1, ss, 0, "visit_seq", 5, "next_element_seed")]:
        call(t, reader, reader+offset, arm)
        i, = [i for i, (_, _, sym, _) in enumerate(inner[2]) if tag in sym.name]
        visitor = follow(inner, i, arm, tag)
        seed_fn = follow(visitor, index, seed, seed_tag)
        call(t, arm, arm+visitor[2][index][0]-1, seed)
        call(t, seed, seed+seed_fn[2][field][0]-1, record)
        result = follow(seed_fn, field, record, "deserialize_struct", False)
        if arm == ma:
            common = result
        else:
            if not (common is result):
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
    objects = m.load(first, second)
    anchors(t)
    records, bodies, bindings = [], b"", {}
    sections = set()
    for a, (market, kind, parent, *_) in PLAN.items():
        edges = EDGES[a]
        obj = objects[3]
        fn, = [f for f in obj.funcs if all(mark in f[0] for mark in
               ("4Rows", "4User", "TwapId", "StrRead", "visit_map", market, kind))]
        name, code, fields, section, _ = fn
        print("section", section, hex(a), name)
        if not (section not in sections):
            raise AssertionError()
        sections.add(section)
        nested(t, objects, a, fn)
        n = len(code)
        if not (n == 881):
            raise AssertionError()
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
            if dest in (edges[j] for j in (2, 3, 5, 7, 15, 17)):
                if not (market in label and kind in label):
                    raise AssertionError()
            if resolved in (0x635de30, 0x1681da0, 0x1680cab):
                if not ({0x635de30: "_rjem_sdallocx", 0x1681da0: "panic_const_add_overflow",
                        0x1680cab: "panic_in_cleanup"}[resolved] in label):
                    raise AssertionError()
            print("child unit, source size, target size, qualified", helpers)
            print(hex(x), k, add, hex(dest), hex(resolved), label)
            refs.append(dict(symbol=label, destination=dest, resolved=resolved, helpers=helpers))
            rels.append(dict(offset=x, width=4, kind=k, addend=add))
        spans = list(zip([0]+[x+4 for x, *_ in fields], [x for x, *_ in fields]+[n]))

        def matches(b):
            return (len(b) == n and all(b[l:r] == code[l:r] for l, r in spans)
                    and all(a+x+4+v.i32(b, x) == d for (x, *_), d in zip(fields, edges, strict=True)))

        if not (matches(target) and not matches(t.read(a+1, n)) and not matches(t.read(a-1, n))):
            raise AssertionError()
        for off, raw in [(0x65, "486bcb38"), (0x251, "486bf038"), (0x328, "486bf038")]:
            if not (target[off:off+4].hex() == raw):
                raise AssertionError()
        if not (not matches(target[:-1]) and not matches(target+b"\0")):
            raise AssertionError()
        same_layout = [p for p in t.bylen[n] if all(t.read(p+l, r-l) == code[l:r] for l, r in spans)]
        # matches() is anchored to a. For other starts use their own PC.
        exact = [p for p in same_layout if all(p+x+4+v.i32(t.read(p+x, 4), 0) == d
                 for (x, *_), d in zip(fields, edges, strict=True))]
        if not (exact == [a]):
            raise AssertionError((same_layout, exact))
        if not (set(same_layout) == {*PLAN, 0x278fb60}):
            raise AssertionError()
        print("layout peers", [hex(b) for b in same_layout], "unique binding", hex(a))
        for peer in same_layout:
            if peer == a:
                continue
            other = t.read(peer, n)
            if not (not matches(other)):
                raise AssertionError()
            for j in (2, 3, 5, 7, 15, 17):
                x = fields[j][0]
                alternate = peer+x+4+v.i32(other, x)
                if not (alternate != edges[j]):
                    raise AssertionError()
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
        if a == CONTROL:
            if not (code == bodies[:n]):
                raise AssertionError()
            continue
        records.append(dict(start=a, end=a+n, frame=frames[a], caller=parent, symbol=name,
                            unit=3, section=section,
                            source_offset=len(bodies), source_body_sha256=v.sha(code),
                            target_body_sha256=v.sha(target), relocations=rels, references=refs,
                            cfi=cfi, lsda=lsda, comparison=stats))
        bodies += code
    if not (len({r["source_body_sha256"] for r in records}) == 1):
        raise AssertionError()
    if not (len({r["target_body_sha256"] for r in records}) == len(CASES)):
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
