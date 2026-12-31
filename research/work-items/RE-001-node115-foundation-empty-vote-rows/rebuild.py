"""RE-001 #3906. Empty secondary map nested in the unit vote tracker."""
import argparse
import json
from pathlib import Path
import struct
import sys

P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

START = 0x3304870
PARENT = 0x3342410


def load(folder):
    paths = sorted(folder.glob("vote_rows.*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def rows(functions):
    return [(o, f) for o, f in functions if "5empty4Rows" in f[0] and "9any_inner" in f[0]]


def arms(t, o, fn, ops):
    _, _, f, sec, _ = fn
    table, pos, _ = o.referent(f[0][2], 0)
    assert pos == 0 and o.bytes(table) == bytes(972) and len(o.relocs[table]) == 243
    assert o.referent(f[2][2], 0)[0] == table and f[2][3] == 896
    offsets = []
    for x in range(0, 972, 4):
        k, label, add = o.relocs[table][x]
        assert k == 2 and label["st_shndx"] == sec
        base = 0x730548 if x < 900 else 0x7308cc
        dest = START + label["st_value"] + add - x + (base - 0x730548)
        assert dest in ops
        offsets.append(dest-base)
    native = t.read(0x730548, 972)
    assert struct.pack("<243i", *offsets) == native
    for i, v in enumerate(offsets):
        assert struct.pack("<i", v ^ 1) != native[i*4:i*4+4]
    print("tables", key.sha(native), len(set(offsets[:225])), len(set(offsets[225:])))
    return offsets


def children(t, functions, o, fn, destinations):
    seen = {}
    for (x, k, s, _), d in zip(fn[2], destinations, strict=True):
        if k not in (4, 9):
            continue
        a = t.rel[d] if k == 9 else d
        name = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
        if a == 0x63f0a50:
            assert name == "_Unwind_Resume"
            continue
        assert a in t.fde
        if a in seen:
            assert seen[a]["symbol"] == name
            continue
        child, = [f for obj, f in functions if f[0] == name and
                  (s["st_shndx"] == "SHN_UNDEF" or obj is o)]
        n = t.fde[a]-a
        native, b = t.read(a, n), child[1]
        fields = key.state.rows_for(child)
        match = key.visitors.matches(b, native, fields)
        seen[a] = dict(symbol=name, field=x, target=a, source_bytes=len(b), target_bytes=n,
                       source_sha256=key.sha(b), target_sha256=key.sha(native), qualified=match)
        print("child", hex(a), len(b), n, match)
    assert len(seen) == 14
    assert {a for a, r in seen.items() if not r["qualified"]} == {
        0x33fbad0, 0x2f3a020, 0x3793bf0, 0x30273d0, 0x3010b10}
    return list(seen.values())


def run(t, folder):
    functions = load(folder)
    (other, alt), (o, fn) = sorted(rows(functions), key=lambda p: len(p[1][1]))
    assert len(alt[1]) == 2058 and len(alt[2]) == 35
    print("rlib", len(alt[1]), key.sha(alt[1]))
    name, b, f, sec, pos = fn
    assert "9vote_rows" in name and "13ReadRefReader" in name
    assert pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[START]-START == 2179
    ops = key.tracker.instructions(t, START)
    native = t.read(START, len(b))
    frame = key.visitors.unwind(t, START, o, sec)
    assert len(bytes.fromhex(frame["table"])) == 64
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    assert stats["relocation_qualified"] and len(f) == 39
    assert not key.state.operand_check(t, o, fn, START)[1]
    offsets = arms(t, o, fn, ops)
    destinations, slots, names = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        assert k in (2, 4, 9) and add == (896 if i == 2 else -4)
        assert b[x:x+4] == bytes(4)
        d = key.visitors.rel(t, START+x)
        destinations.append(d)
        if k == 9:
            slots[hex(d)] = t.rel[d]
        symbol = s.name or o.sections[s["st_shndx"]].name
        fields[i]["symbol"] = symbol
        base = d-4-add
        assert names.setdefault(symbol, base) == base
        struct.pack_into("<i", placed, x, base+add-(START+x))
        if k == 2 and i not in (0, 2):
            j, p, _ = o.referent(s, 0)
            raw = o.bytes(j)[p:p+24]
            if d == 0x64622f0:
                assert raw == t.read(d, 24)
                kind, text, delta = o.relocs[j][p]
                assert kind == 1
                idx, at, _ = o.referent(text, delta)
                assert o.bytes(idx)[at:at+27] == t.read(t.rel[d], 27) == b"failed to fill whole buffer"
            else:
                assert t.read(t.rel[d], 61).endswith(b"rmp-serde/src/decode.rs")
                assert raw[16:] == t.read(d+16, 8)
    assert placed == native
    assert destinations[:5] == [0x730548, 0x64e2e58, 0x7308cc, 0x2f3a020, 0x32f8a70]
    assert t.rel[0x64e2e58] == 0x33fbad0 and "7any_num" in f[1][2].name
    assert f[1][:2] == (0xa7, 9) and b[0xa5:0xa7] == bytes.fromhex("ff15")
    assert destinations[11] == 0x3793bf0
    assert not key.visitors.matches(b, t.read(START+1,len(b)), fields)
    assert not key.visitors.matches(b[:-1], native, fields)
    for i in range(len(f)):
        assert not key.visitors.matches(b, native, fields[:i]+fields[i+1:])
    masked = {p for x,*_ in f for p in range(x,x+4)}
    for i in range(len(b)):
        wrong = bytearray(native)
        wrong[i] ^= 1
        assert wrong != placed and key.visitors.matches(b, wrong, fields) == (i in masked)
    print(hex(START), key.sha(b), stats["raw_equal_bytes"], stats["equal_non_relocation_bytes"])
    row = dict(start=START, end=t.fde[START], offset=0, component="foundation", dependency="vendored-crates",
               symbol="rmp-serde any_inner for L1Map empty-key visitor (NoVoter, unit model)",
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=destinations, got=slots, arms=offsets,
               unwind=frame, children=children(t, functions, o, fn, destinations), **stats)
    return b, dict(target_sha256=key.state.SHA, windows=[row], windows_total=1,
                   bytes_total=len(b), raw_equal_bytes=stats["raw_equal_bytes"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert __debug__ and len({d.resolve() for d in args.dirs}) == 3
    t = key.state.Target()
    print("node115",key.state.SHA)
    callers = key.tracker.instructions(t, PARENT)
    for site in (0x3342618, 0x3342dad):
        assert callers[site].bytes[0] == 232 and key.visitors.rel(t, site+1) == START
        print("caller", hex(PARENT), hex(site), callers[site].bytes.hex())
    pool, doc = run(t, args.dirs[0])
    assert (pool,doc) == run(t, args.dirs[1])
    (owner, control), = rows(load(args.dirs[2]))
    assert len(control[1]) == 2178 and control[1][0xa5] == 232
    x, k, symbol, add = control[2][1]
    assert (x, k, add) == (0xa6, 4, -4)
    assert "7any_num" in (symbol.name or owner.sections[symbol["st_shndx"]].name)
    print("no rlib consumer", len(control[1]),key.sha(control[1]))
    for name, blob in [("bodies.bin",pool),("census.json",json.dumps(doc,indent=2, sort_keys=True).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        assert (P/name).read_bytes() == blob
        print(name,key.sha(blob))
