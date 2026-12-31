"""Compare the complete Proposal visitor, its category reader and the two Expected displays."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items").resolve()
sys.path.insert(0, str(ITEMS / "RE-008-staking-vote-map-bytes"))
from verify import GOT, load, sha, state, unwind, visitors, writers
from check import check_data

START = 0x480c840
CAT = 0x4e16b80
LENGTHS = (44, 587, 697, 1306, 1429, 1543, 1758)
CALLS = {
    **{x: ("invalid_length", 0x47d2d20) for x in (58, 607, 717, 1326, 1449, 1563, 1778)},
    139: ("StringVisitor", 0x5891f90), 244: ("StringVisitor", 0x5891f90),
    367: ("4Time", 0x4e36a50), 459: ("5L1Map", 0x5899770),
    907: ("4User", 0x537f800), 1100: ("6custom", 0x4892290),
    1131: ("ProposalCategory", CAT), 1621: ("8BTreeMap", 0x5242a80),
    1844: ("drop_in_placeI", 0x484f200), 1920: ("_Unwind_Resume", 0x63f0a50),
}
SLOTS = dict(GOT, Unexpected=(0x64dfed0, 0x5c4f380))


def refer(obj, sym, defs):
    if not obj.referent(sym, 0):
        obj, sym = defs[sym.name]
    i, p, n = obj.referent(sym, 0)
    return obj, i, p, obj.bytes(i)[p:p+n] if n else obj.bytes(i)[p:]


OTHER = {
    0x5891f90: (0x64b4fd0, 0x5942330, 0x459940, b"a string"),
    0x4e36a50: (0x649d5a0, 0x4e397b0, 0x7bd294, b"tuple struct Time"),
    0x5899770: (0x64b1850, 0x5941c70, 0x9385cf, b"a map or a sequence of tuples"),
    0x537f800: (0x64a4f80, 0x53d6310, 0x7c80ab, b"tuple struct User"),
}


def expected(t, obj, sym, defs, funcs, category):
    if category in OTHER:
        vt, va, addr, text = OTHER[category]
    elif category:
        vt, va, addr, text = 0x649b838, 0x4d9c840, 0x7ba267, b"enum ProposalCategory"
    else:
        vt, va, addr, text = 0x649b5b8, 0x4d9c940, 0x7b9f69, b"tuple struct VoteWeight"
    o, i, p, table = refer(obj, sym, defs)
    assert table == t.read(vt, 32) == struct.pack("<4Q", 0, 0, 1, 0)
    k, method, add = o.relocs[i][p+24]
    assert (k, add) == (1, 0) and "Expected3fmt" in method.name and t.rel[vt+24] == va
    _, code, fields, _, pos = funcs[method.name]
    (off, kind, string, add), = fields
    assert pos == 0 and len(code) == t.fde[va]-va == 25 and (off, kind, add) == (14, 2, -4)
    owner = defs[method.name][0]
    owner, j, q, _ = refer(owner, string, defs)
    assert owner.bytes(j)[q:q+len(text)] == t.read(addr, len(text)) == text
    assert code[14:18] == bytes(4)
    placed = code[:14]+struct.pack("<i", addr-va-18)+code[18:]
    assert placed == t.read(va, 25)
    return vt, dict(method=hex(va), literal=text.decode(), at=hex(addr), raw=code.hex(), placed=placed.hex())


def data(t, obj, sym, defs, funcs, x, category):
    if not category and x in LENGTHS:
        o, i, p, desc = refer(obj, sym, defs)
        k, s, add = o.relocs[i][p]
        j, q, _ = o.referent(s, add)
        literal = b"struct Proposal with 7 elements"
        assert k == 1 and desc == t.read(0x64997c8, 16) == struct.pack("<QQ", 0, len(literal))
        assert t.rel[0x64997c8] == 0x90fcbe
        assert o.bytes(j)[q:q+len(literal)] == t.read(0x90fcbe, len(literal)) == literal
        return 0x64997c8, dict(literal=literal.decode(), at="0x90fcbe")
    if not category and x-7 in LENGTHS:
        return 0x64978f8, check_data(t, obj, sym, defs, funcs, 48, 0x64978f8)
    if x == (90 if category else 1023):
        return expected(t, obj, sym, defs, funcs, category)
    if x == (146 if category else 1087):
        literal = refer(obj, sym, defs)[3]
        assert literal == t.read(0x44f07a, 30) == b"\x0einvalid type: \xc0\x0b, expected \xc0\0"
        return 0x44f07a, dict(format_hex=literal.hex())
    assert x in ((227,) if category else (1745, 1790, 1805, 1820))
    return 0x649cef8, check_data(t, obj, sym, defs, funcs, 517, 0x649cef8)


def compare(t, folder):
    (obj, fn), funcs, defs = load(folder, "Proposal")
    name, code, fields, section, pos = fn
    assert t.fde[START] == 0x480cfc4 and len(code) == 1924 and pos == 0
    assert t.fde[0x4aa3b80] == 0x4aa6d5e
    site = writers.tracker.instructions(t, 0x4aa3b80)[0x4aa4b72]
    assert site.bytes[0] == 232 and visitors.rel(t, site.address+1) == START
    ops = writers.tracker.instructions(t, START)
    assert ops[0x480c877].op_str == "esi, esi"
    for i, addr in enumerate((0x480ca99, 0x480cb07, 0x480cd68, 0x480cde3, 0x480ce55, 0x480cf2c), 1):
        assert ops[addr].op_str == f"esi, {i}"
    assert ops[0x480ceaf].op_str == "rcx, 3" and ops[0x480ceb3].op_str == "rsi, [rcx + rcx*4]"
    helpers = {}
    bindings = {}

    def place(o, function, start):
        label, body, rels, sec, offset = function
        cat = start == CAT
        assert offset == 0 and len(body) == t.fde[start]-start and len(rels) == (7 if cat else 49)
        target = t.read(start, len(body))
        ins = writers.tracker.instructions(t, start)
        assert [i.address+i.size-4-start for i in ins.values()
                if i.mnemonic == "call" or "rip" in i.op_str] == [x for x, *_ in rels]
        rows = writers.masks(rels, body)
        hits = [a for a in t.bylen[len(body)] if visitors.matches(body, t.read(a, len(body)), rows)]
        assert start in hits and (cat or hits == [START])
        linked = bytearray(body)
        calls = {161: ("6custom", 0x4892290)} if cat else CALLS
        for row, (x, k, s, add) in zip(rows, rels, strict=True):
            ref = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
            if k == 9:
                (dst, ptr), = [pair for key, pair in SLOTS.items() if key in ref]
                assert t.rel[dst] == ptr and ptr in t.fde
                row.update(pointee=hex(ptr))
            elif k == 2 and x != (134 if cat else 1075):
                dst, meta = data(t, o, s, defs, funcs, x, cat)
                row.update(meta)
            else:
                part, dst = calls[x] if k == 4 else ("Display", 0x57a6f70)
                assert part in ref and bindings.setdefault(dst, ref) == ref
                if dst != 0x63f0a50 and dst not in helpers:
                    _, b, rr, _, _ = funcs[ref]
                    actual = t.read(dst, t.fde[dst]-dst)
                    mask = writers.masks(rr, b)
                    assert len(b) == len(actual)
                    skip = {j for v, *_ in rr for j in range(v, v+4)}
                    diffs = [i for i, (u, v) in enumerate(zip(b, actual)) if i not in skip and u != v]
                    assert bool(diffs) == (dst == 0x5242a80)
                    helpers[dst] = dict(length=len(b), compiled_sha256=sha(b), target_sha256=sha(actual),
                                        masks=mask, differences=diffs)
                    if diffs:
                        helpers[dst].update(raw=b.hex(), target=actual.hex())
            assert visitors.rel(t, start+x) == dst
            struct.pack_into("<i", linked, x, dst+add-start-x)
            row.update(destination=hex(dst), symbol=ref)
        assert linked == target
        for r in rows:
            assert not visitors.matches(body, target, [m for m in rows if m != r])
        for shift in (-1, 1):
            assert not visitors.matches(body, t.read(start+shift, len(body)), rows)
        assert not visitors.matches(body[:-1], target, rows)
        mask = {j for x, *_ in rels for j in range(x, x+4)}
        for i in range(len(body)):
            bad = linked.copy()
            bad[i] ^= 1
            assert bad != target and visitors.matches(body, bad, rows) == (i in mask)
        return dict(start=start, end=t.fde[start], symbol=label, source_offset=0,
                    source_body_sha256=sha(body), target_body_sha256=sha(target), placed_sha256=sha(linked),
                    raw_equal=sum(u == v for u, v in zip(body, target)), placed=linked.hex(),
                    candidates=len(t.bylen[len(body)]), hits=hits, relocations=rows)

    row = place(obj, fn, START)
    assert len(helpers) == 10
    for a in OTHER:
        symbol = bindings[a]
        owner = defs[symbol][0]
        _, body, rels, sec, _ = funcs[symbol]
        vt, diagnostic = expected(t, owner, rels[0][2], defs, funcs, a)
        buf = bytearray(body)
        dests = (vt, 0x64dfed0, 0x57a6f70, 0x44f07a, 0x4892290)
        assert [k for _, k, *_ in rels] == [2, 9, 2, 2, 4]
        assert "Unexpected" in rels[1][2].name and rels[2][2].name == bindings[0x57a6f70]
        assert rels[4][2].name == bindings[0x4892290]
        assert refer(owner, rels[3][2], defs)[3] == t.read(0x44f07a, 30)
        for (x, k, sym, add), dst in zip(rels, dests, strict=True):
            struct.pack_into("<i", buf, x, dst+add-a-x)
        assert buf == t.read(a, len(body))
        helpers[a].update(diagnostic=diagnostic, raw=body.hex(), placed=buf.hex(),
                          destinations=list(map(hex, dests)))
    category = bindings[CAT]
    cat = place(defs[category][0], funcs[category], CAT)
    cat.update(raw=funcs[category][1].hex(), unwind=visitors.unwind(t, CAT, defs[category][0], funcs[category][3]))
    row.update(category=cat, helpers={hex(k): v for k, v in helpers.items()}, caller=hex(site.address),
               unwind=unwind(t, START, obj, section))
    swapped = bytearray.fromhex(row["placed"])
    for x, y in ((367, 907), (907, 367)):
        struct.pack_into("<i", swapped, x, CALLS[y][1]-START-x-4)
    assert swapped != t.read(START, len(code))
    old = [state.Obj(p) for p in sorted((folder/"control").glob("*.o")) if b"8Proposal" in p.read_bytes()]
    (symbol, short, rels, _, _), = [f for o in old for f in o.funcs if "8Proposal" in f[0] and
                                   "visit_seq" in f[0] and "SeqDeserializer" in f[0] and "rmp_serde" in f[0]]
    assert len(short) == 1791 and any("10VoteWeight" in s.name for _, _, s, _ in rels)
    assert not visitors.matches(short, t.read(START, len(code)), writers.masks(rels, short))
    row.update(control=dict(symbol=symbol, raw=short.hex(), fields=writers.masks(rels, short)),
               source=sha((folder/"types/src/lib.rs").read_bytes()), lock=sha((folder/"Cargo.lock").read_bytes()))
    return code, row


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", nargs=2, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    t = state.Target()
    code, row = compare(t, args.builds[0])
    assert (code, row) == compare(t, args.builds[1])
    doc = dict(target_sha256=state.SHA, records=[row])
    for file, body in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", code)]:
        if args.write:
            (HERE/file).write_bytes(body)
        assert (HERE/file).read_bytes() == body
        print(file, sha(body))
    print(state.SHA, "Linux x86-64 node #115")
    for r in (row, row["category"]):
        n = r["end"] - r["start"]
        print(hex(r["start"]), r["raw_equal"], "raw,", n-4*len(r["relocations"]), "unmasked,",
              n, "placed,", r["candidates"], "same size,", len(r["hits"]), "masked hits")
    print("Two builds agree. 1791 B control rejected. LSDA bytes", len(bytes.fromhex(row["unwind"]["table"])))
    print("BTreeMap drop 0x5242a80 differences", row["helpers"]["0x5242a80"]["differences"])
