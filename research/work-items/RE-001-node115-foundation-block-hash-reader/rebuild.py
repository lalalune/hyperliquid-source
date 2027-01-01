"""RE-001 #3906. Static comparison of the JSON block hash reader and array path."""
import argparse
import json
from pathlib import Path
import re
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

OUTER, INNER = 0x3d411c0, 0x3d44b70
CASES = {
    OUTER: ("10FixedBytesKj20_", "alloy-primitives FixedBytes<32> Deserialize, JSON StrRead", 1692),
    INNER: ("12FixedVisitorKj20_", "alloy-primitives FixedVisitor<32> visit_seq, JSON StrRead", 324),
}


def load(folder):
    paths = sorted(folder.glob("fixed_read.fixed_read.*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def choose(functions, a):
    role = "11deserializeQ" if a == OUTER else "9visit_seq"
    tokens = (CASES[a][0], role, "16alloy_primitives", "10serde_json", "7StrRead")
    pair, = [(o, f) for o, f in functions if f[0].startswith("_RI") and all(k in f[0] for k in tokens)]
    return pair


def symbol(o, s):
    return s.name or re.sub(r"^\.text(?:\.unlikely)?\.", "", o.sections[s["st_shndx"]].name)


def data(t, o, fn, destinations, ops):
    arms = []
    for (x, k, s, add), d in zip(fn[2], destinations, strict=True):
        if k != 2:
            continue
        sec, pos, _ = o.referent(s, 0)
        raw = o.bytes(sec)
        rels = o.relocs[sec]
        assert pos == 0
        if d == 0x7bc718:
            assert raw == bytes(132) and len(rels) == 33
            for i in range(0, 132, 4):
                kind, label, delta = rels[i]
                assert kind == 2 and label["st_shndx"] == fn[3]
                dest = OUTER + label["st_value"] + delta - i
                assert dest in ops and struct.pack("<i", dest-d) == t.read(d+i, 4)
                assert struct.pack("<i", (dest-d)^1) != t.read(d+i, 4)
                arms.append(dest)
            print("dispatch", hex(d), len(arms), len(set(arms)), key.sha(t.read(d, 132)))
        elif d == 0x6479948:
            assert raw == t.read(d, 32) == struct.pack("<4Q", 0, 0, 1, 0)
            kind, method, delta = rels[24]
            assert kind == 1 and delta == 0 and "8Expected3fmt" in method.name
            assert t.rel[d+24] == 0x3d527f0
        else:
            assert d in (0x6479d30, 0x6479da8, 0x6479dc0)
            size, line, col = struct.unpack("<QII", t.read(d+8, 16))
            native = t.read(t.rel[d], size)
            n, l, c = struct.unpack("<QII", raw[8:])
            kind, path, delta = rels[0]
            assert kind == 1
            j, start, _ = o.referent(path, delta)
            local = o.bytes(j)[start:start+n]
            suffix = b"/src/read.rs" if d == 0x6479d30 else b"/src/de.rs"
            assert native.endswith(suffix) and local.endswith(suffix)
            assert (line, col, l, c) == {0x6479d30: (570, 9, 597, 9),
                                         0x6479da8: (1434, 17, 1434, 17),
                                         0x6479dc0: (1445, 17, 1445, 17)}[d]
            print("location", hex(d), suffix, (line, col), (l, c))
    return arms


def helpers(t, functions, o, fn, dests):
    seen = {}
    for (x, k, s, _), d in zip(fn[2], dests, strict=True):
        name = symbol(o, s)
        if k == 9:
            d = t.rel[d]
        if k == 2:
            continue
        if d == 0x63f0a50:
            assert name == "_Unwind_Resume"
            continue
        if d in seen:
            assert seen[d]["symbol"] == name
            continue
        assert d in t.fde
        native = t.read(d, t.fde[d]-d)
        candidates = [f for obj, f in functions if f[0] == name and
                      (s["st_shndx"] == "SHN_UNDEF" or obj is o)]
        row = dict(target=d, target_bytes=len(native), target_sha256=key.sha(native),
                   symbol=name, qualified=False)
        if len(candidates) == 1:
            child, = candidates
            b = child[1]
            row.update(source_bytes=len(b), source_sha256=key.sha(b),
                       qualified=key.visitors.matches(b, native, key.state.rows_for(child)))
        seen[d] = row
        print("child", hex(d), row.get("source_bytes"), len(native), row["qualified"])
    return list(seen.values())

def compare(t, functions, o, fn, a, offset):
    name, b, f, sec, pos = fn
    assert pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[a]-a == CASES[a][2]
    ops = key.tracker.instructions(t, a)
    native = t.read(a, len(b))
    frame = key.visitors.unwind(t, a, o, sec)
    assert len(bytes.fromhex(frame["table"])) == (80 if a == OUTER else 20)
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    assert stats["relocation_qualified"] and len(f) == (39 if a == OUTER else 10)
    assert not key.state.operand_check(t, o, fn, a)[1]
    destinations, slots, names = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        assert k in (2, 4, 9) and add == -4
        assert b[x:x+4] == bytes(4)
        d = key.visitors.rel(t, a+x)
        destinations.append(d)
        if k == 9:
            slots[hex(d)] = t.rel[d]
        symbol = s.name or o.sections[s["st_shndx"]].name
        fields[i]["symbol"] = symbol
        base = d-4-add
        assert names.setdefault(symbol, base) == base
        struct.pack_into("<i", placed, x, base+add-(a+x))
    assert placed == native
    offsets = data(t, o, fn, destinations, ops)
    if a == OUTER:
        assert destinations[3] == INNER and "12FixedVisitorKj20_" in f[3][2].name
        assert destinations[7:9] == [0x3d477c0, 0x3d3c500]
        assert len(offsets) == 33
    else:
        assert destinations[:4] == [0x3f4cb30, 0x3f86140]*2
        assert destinations[7] == 0x3d472e0
        for x, expected in [(0x70, "4983fe20"), (0x122, "bf21000000")]:
            assert native[x:x+len(bytes.fromhex(expected))].hex() == expected
        for site in [0x3d44baf, 0x3d44bba, 0x3d44bd1, 0x3d44bf7, 0x3d44bfe, 0x3d44c11]:
            print("edge", hex(site), ops[site].bytes.hex(), ops[site].mnemonic, ops[site].op_str)
        assert [int(ops[site].op_str, 16) for site in
                (0x3d44baf, 0x3d44bba, 0x3d44bd1, 0x3d44bf7, 0x3d44bfe, 0x3d44c11)] == [
                    0x3d44c3d, 0x3d44c88, 0x3d44c3d, 0x3d44c13, 0x3d44c63, 0x3d44c92]
    assert slots["0x64df4a0"] == 0x635de30
    assert not key.visitors.matches(b, t.read(a+1, len(b)), fields)
    assert not key.visitors.matches(b[:-1], native, fields)
    for i, (x, *_) in enumerate(f):
        assert not key.visitors.matches(b, native, fields[:i]+fields[i+1:])
        wrong = bytearray(native)
        wrong[x] ^= 1
        assert key.visitors.matches(b, wrong, fields) and wrong != placed
        assert struct.unpack_from("<i", wrong, x)[0]+a+x+4 != destinations[i]
    wrong = bytearray(native)
    wrong[0] ^= 1
    assert not key.visitors.matches(b, wrong, fields)
    print(hex(a), key.sha(b), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
    children = helpers(t, functions, o, fn, destinations)
    assert (len(children), sum(c["qualified"] for c in children)) == (
        (18, 9) if a == OUTER else (5, 1))
    print("controls passed: shift, truncation, opcode and", len(fields), "individual fields")
    row = dict(start=a, end=t.fde[a], offset=offset, component="foundation", dependency="vendored-crates",
               symbol=CASES[a][1],
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=destinations, got=slots, arms=offsets,
               unwind=frame, children=children, **stats)
    return b, row


def run(t, folder):
    functions = load(folder)
    blob, windows = b"", []
    for a in CASES:
        o, fn = choose(functions, a)
        b, row = compare(t, functions, o, fn, a, len(blob))
        blob += b
        windows.append(row)
    return blob, dict(target_sha256=key.state.SHA, windows=windows, windows_total=len(windows),
                      bytes_total=len(blob), raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert __debug__ and len({d.resolve() for d in args.dirs}) == 3
    t = key.state.Target()
    print("node115", key.state.SHA)
    for parent, end, site, target in ((0x3752ce0, 0x3753017, 0x3752e4d, OUTER),
                                      (OUTER, 0x3d4185c, 0x3d412f5, INNER)):
        assert t.fde[parent] == end
        ins = key.tracker.instructions(t, parent)[site]
        assert ins.bytes[0] == 232 and key.visitors.rel(t, site+1) == target
        print(hex(parent), hex(site), ins.bytes.hex(), hex(target))
    pool, doc = run(t, args.dirs[0])
    assert (pool, doc) == run(t, args.dirs[1])
    controls = load(args.dirs[2])
    for a, length in [(OUTER, 1556), (INNER, 236)]:
        _, control = choose(controls, a)
        assert len(control[1]) == length != CASES[a][2]
        print("without io drop", hex(a), length, key.sha(control[1]))
    for name, blob in [("bodies.bin", pool), ("census.json", json.dumps(doc, indent=2, sort_keys=True).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        assert (P/name).read_bytes() == blob
        print(name, key.sha(blob))
