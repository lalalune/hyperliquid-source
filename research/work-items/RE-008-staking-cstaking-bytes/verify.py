"""RE-008 #3928. CStaking readers over copied bytes. No target execution."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-008-staking-epoch-bytes"))
from check import GOT, check_data, sha, state, unwind, visitors, writers

CASES = (
    (0x1830030, 0x19123b0, 0x19129fe, 0x1914762, 0x641ed30, 0x641ce90, 0x642e2b8),
    (0x2fb5e50, 0x31db850, 0x31dbe9e, 0x31ddc02, 0x6464340, 0x64624d0, 0x6473f88),
)
SLOTS = dict(GOT, jail_votes=(0x64e2778, 0x3c3a010))


def load(folder):
    path = folder / "x86_64-unknown-linux-gnu/release/deps"
    objects = []
    for p in sorted(path.glob("alt_state_decode_bin-*.rcgu.o")):
        with p.open("rb") as f:
            if f.read(4) == b"\x7fELF":
                objects.append(state.Obj(p))
    funcs = {fn[0]: fn for obj in objects for fn in obj.funcs}
    defs = {s.name: (obj, s) for obj in objects for s in obj.st.iter_symbols()
            if s.name and isinstance(s["st_shndx"], int)}
    pair, = [(obj, fn) for obj in objects for fn in obj.funcs
             if all(k in fn[0] for k in ("8CStaking", "7Visitor9visit_seq", "11deserializeNtB6_9___Visitor", "SeqDeserializer", "Copied", "rmp_serde"))]
    return pair, funcs, defs


def data(t, obj, sym, defs, funcs, dst, case):
    diag, vt, loc = case[-3:]
    if dst in (vt, loc):
        return check_data(t, obj, sym, defs, funcs, 48 if dst == vt else 517, dst)
    i, p, _ = obj.referent(sym, 0)
    if dst == diag:
        text = b"struct CStaking with 26 elements"
        kind, ref, add = obj.relocs[i][p]
        assert kind == 1
        j, pos, _ = obj.referent(ref, add)
        assert obj.bytes(i)[p:p+16] == t.read(dst, 16) == struct.pack("<QQ", 0, len(text))
        assert obj.bytes(j)[pos:pos+len(text)] == t.read(t.rel[dst], len(text)) == text
        return dict(literal=text.decode(), at=hex(t.rel[dst]))
    seconds = {0x459ac0: 86400.0, 0x4599f8: 864000.0}[dst]
    assert obj.bytes(i)[p:p+8] == t.read(dst, 8) == struct.pack("<d", seconds)
    return dict(seconds=seconds)


def compare(t, built, case):
    (obj, (symbol, code, fields, section, pos)), funcs, defs = built
    start, parent, site, end, *_ = case
    assert pos == 0 and t.fde[start] == start+len(code) == start+6200
    assert t.read(start+6200, 1) == b"\xcc" and t.fde[parent] == end
    op = writers.tracker.instructions(t, parent)[site]
    assert op.bytes[0] == 232 and visitors.rel(t, site+1) == start
    native = t.read(start, len(code))
    ops = writers.tracker.instructions(t, start)
    offsets = [i.address+i.size-4-start for i in ops.values()
               if i.mnemonic == "call" or "rip" in i.op_str]
    assert offsets == [x for x, *_ in fields]
    assert Counter(k for _, k, *_ in fields) == {2: 43, 4: 80, 9: 10}
    rows = writers.masks(fields, code)
    hits = [a for a in t.bylen[6200] if visitors.matches(code, t.read(a, 6200), rows)]
    assert sorted(hits) == [c[0] for c in CASES]
    placed = bytearray(code)
    helpers, destinations = {}, {}
    for row, (x, k, sym, add) in zip(rows, fields):
        name = sym.name or obj.sections[sym["st_shndx"]].name.removeprefix(".text.")
        dst = visitors.rel(t, start+x)
        assert destinations.setdefault(name, dst) == dst
        if k == 2:
            row.update(data(t, obj, sym, defs, funcs, dst, case))
        elif name == "memcpy":
            assert k == 9 and dst == 0x64df508
            row.update(writers.check_memcpy(t, dst))
        elif name == "_Unwind_Resume":
            assert k == 4 and dst == 0x63f0a50
        else:
            target = dst
            if k == 9:
                (slot, target), = [v for key, v in SLOTS.items() if key in name]
                assert slot == dst and t.rel[dst] == target
                row.update(pointee=hex(target))
            assert target in t.fde
            if name in funcs:
                _, b, rr, _, _ = funcs[name]
                actual = t.read(target, t.fde[target]-target)
                match = visitors.matches(b, actual, writers.masks(rr, b))
                helpers[hex(target)] = dict(compiled=len(b), target=len(actual), masked_equal=match,
                                             compiled_sha256=sha(b), target_sha256=sha(actual))
            else:
                assert name == "_rjem_sdallocx"
        struct.pack_into("<i", placed, x, dst + add - start - x)
        row.update(destination=hex(dst), symbol=name)
    assert len(helpers) == 44
    assert sum(h["masked_equal"] for h in helpers.values()) == (37 if case == CASES[0] else 32)
    assert placed == native
    assert "CValidator" in next(r["symbol"] for r in rows if r["offset"] == 427)
    assert "4User" in next(r["symbol"] for r in rows if r["offset"] == 624)
    assert "dying_next" in next(r["symbol"] for r in rows if r["offset"] == 1127)
    # A wrong edge to the other set visitor survives masking but fails placement.
    wrong = placed.copy()
    struct.pack_into("<i", wrong, 427, visitors.rel(t, start+624)-4-start-427)
    assert wrong != native and visitors.matches(code, wrong, rows)
    assert not visitors.matches(code[:-1], native, rows)
    for shift in (-1, 1):
        assert not visitors.matches(code, t.read(start+shift, len(code)), rows)
    for i in range(len(rows)):
        assert not visitors.matches(code, native, rows[:i]+rows[i+1:])
    mask = {q for x, *_ in fields for q in range(x, x+4)}
    assert len(mask) == 532
    for i in range(len(code)):
        corrupt = placed.copy()
        corrupt[i] ^= 1
        assert corrupt != native
        if i in mask or i in (0, 1, 6199):
            assert visitors.matches(code, corrupt, rows) == (i in mask)
    return dict(start=start, end=start+6200, caller=hex(parent), call=hex(site), raw=native.hex(),
                symbol=symbol, source_offset=0, source_body_sha256=sha(code),
                raw_equal=sum(x == y for x, y in zip(code, native)), target_body_sha256=sha(native),
                placed_sha256=sha(placed), relocations=rows, helpers=helpers,
                candidates=len(t.bylen[6200]), unwind=unwind(t, start, obj, section))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    first = load(args.builds[0])
    code = first[0][1][1]
    records = [compare(t, first, c) for c in CASES]
    del first
    second = load(args.builds[1])
    assert code == second[0][1][1] and records == [compare(t, second, c) for c in CASES]
    del second
    control = load(args.builds[2])[0][1][1]
    assert len(control) == 6192
    report = dict(target_sha256=state.SHA, records=records, user_control=control.hex())
    for file, content in [("census.json", (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
        print(file, sha(content))
    print("Linux x86-64 node #115", state.SHA)
    for r in records:
        h = r["helpers"]
        print(hex(r["start"]), r["raw_equal"], "raw, 5668 unmasked equal, 6200 placed",
              sum(v["masked_equal"] for v in h.values()), "of", len(h), "helpers match outside fields")
    print("Two builds agree. User control 6192. Wrong edge, shift, truncation, field and bit checks passed.")
