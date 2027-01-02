"""RE-001 #3906. Check both encodings of the fourth TwapState field."""
import argparse
import json
import re
from pathlib import Path
import struct
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


P = Path(__file__).resolve().parent
sys.path.insert(0, "research/work-items/RE-008-staking-proposal-key")
import verify as key
import byte_progress

A = 0x30a0690
BASE = 0x67cd58
TABLES = {0: 0, 2: 900, 4: 972, 55: 972}


def load(folder):
    paths = sorted(folder.glob("probe.probe.*.rcgu.o"))
    paths += sorted(folder.glob("probe.fam_a_decode-*.rcgu.o"))
    return [(o, f) for o in map(key.state.Obj, paths) for f in o.funcs]


def choose(functions, market="10PerpMarket", binary=True):
    tokens = ("9TwapState", "9any_inner", "13ReadRefReader", market)
    pair, = [(o, f) for o, f in functions if all(k in f[0] for k in tokens)
             and ("12BinaryConfig" in f[0]) == binary and len(f[1]) > 6000]
    return pair


def dispatch(t, o, fn, ops):
    rel, sec = fn[2:4]
    tab, start, _ = o.referent(rel[0][2], 0)
    assert start == 0 and o.bytes(tab) == bytes(1008) and len(o.relocs[tab]) == 252
    for i, delta in TABLES.items():
        assert o.referent(rel[i][2], 0)[0] == tab and rel[i][3] == delta-4
        assert key.visitors.rel(t, A+rel[i][0]) == BASE+delta
    labels = []
    raw = t.read(BASE, 1008)
    for x in range(0, 1008, 4):
        k, label, add = o.relocs[tab][x]
        assert k == 2 and label["st_shndx"] == sec
        delta = max(v for v in TABLES.values() if v <= x)
        dest = A + label["st_value"] + add - x + delta
        assert dest in ops
        assert dest == BASE + delta + struct.unpack_from("<i", raw, x)[0]
        assert struct.pack("<i", (dest-BASE-delta) ^ 1) != raw[x:x+4]
        labels.append(dest)
    print("dispatch", len(labels), key.sha(raw), list(map(hex, labels[-9:])))
    return labels


def data(t, o, fn, dests):
    texts = {0x7c8b5d: b"Sz", 0x7db4bb: b"Ntl", 0x459f78: b"Time"}
    literals = []
    for i, ((x, k, s, _), d) in enumerate(zip(fn[2], dests, strict=True)):
        if k != 2 or d in t.fde or i in TABLES:
            continue
        if d in texts:
            assert t.read(d, len(texts[d])) == texts[d]
            continue
        j, p, n = o.referent(s, 0)
        raw = o.bytes(j)[p:]
        if d in (0x64622f0, 0x6464640):
            phrase = b"failed to fill whole buffer" if d == 0x64622f0 else b"struct TwapState with 7 elements"
            assert raw == t.read(d, len(raw)) and len(phrase) == struct.unpack_from("<Q", raw, 8)[0]
            kind, sym, add = o.relocs[j][p]
            sec, start, _ = o.referent(sym, add)
            assert kind == 1 and o.bytes(sec)[start:start+len(phrase)] == t.read(t.rel[d], len(phrase)) == phrase
        elif d == 0x64624d0:
            assert raw == t.read(d, 32) == struct.pack("<4Q", 0, 16, 8, 0)
            assert t.rel[d+24] == 0x5c4f180 and o.relocs[j][p+24][0] == 1
        elif d in (0x6464f60, 0x6464f78, 0x6464f90, 0x6464fa8, 0x6464fc0):
            assert t.read(t.rel[d], 61).endswith(b"rmp-serde/src/decode.rs")
            assert raw[16:24] == t.read(d+16, 8)
        elif d in (0x43351a, 0x4325c4):
            size = raw.index(0)+1
            assert t.read(d, size) == raw[:size]
        else:
            assert len(raw) == 1 and raw == t.read(d, 1)
            literals.append(raw)
    assert b"".join(literals) == b"snuSteEustneES"
    print("duplicate then missing keys", b"".join(literals))


def helpers(t, functions, o, fn, dests):
    seen = {}
    for (x, k, s, _), d in zip(fn[2], dests, strict=True):
        name = s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")
        if k == 9:
            d = t.rel[d]
        if k == 2 and d not in t.fde:
            continue
        if d == 0x63f0a50:
            assert name == "_Unwind_Resume"
            continue
        assert d in t.fde
        if (d, name) in seen:
            continue
        n = t.fde[d]-d
        candidates = [(obj, f) for obj, f in functions if f[0] == name and
                      (s["st_shndx"] == "SHN_UNDEF" or obj is o)]
        r = dict(target=d, target_bytes=n, symbol=name, field=x, qualified=False)
        if len(candidates) == 1:
            (obj, child), = candidates
            b, native = child[1], t.read(d, n)
            match = key.visitors.matches(b, native, key.state.rows_for(child))
            r.update(qualified=match, source_bytes=len(b), source_sha256=key.sha(b),
                     target_sha256=key.sha(native))
            if match:
                r["bad_operands"] = key.state.operand_check(t, obj, child, d)[1]
            if d == 0x3d4f3c0:
                assert match and "TimeSeed" in name and not r["bad_operands"]
                assert [key.visitors.rel(t, d+y) for y, *_ in child[2]] == [0x459f78, 0x2f6ca60]
                # The adapter agrees in isolation, but reuses the map symbol
                # where the target has an additional newtype layer.
                assert child[2][1][2].name == fn[2][60][2].name
                assert t.fde[0x2f6ca60] - 0x2f6ca60 == 742
                site = 0x2f6ca9c
                assert key.tracker.instructions(t, 0x2f6ca60)[site].bytes[0] == 232
                assert key.visitors.rel(t, site+1) == 0x2f6fa30
                print("shared Time symbol diverges", hex(d), "0x2f6ca60", hex(site), "0x2f6fa30")
        seen[d, name] = r
        print("child", hex(d), r.get("source_bytes"), n, r["qualified"], r.get("bad_operands"))
    return list(seen.values())


def run(t, folder):
    a = A
    functions = load(folder)
    o, fn = choose(functions)
    name, b, f, sec, pos = fn
    assert pos == 0 and len(b) == len(o.bytes(sec)) == t.fde[a]-a == 7037
    ops = key.tracker.instructions(t, a)
    native = t.read(a, len(b))
    frame = key.visitors.unwind(t, a, o, sec)
    assert len(bytes.fromhex(frame["table"])) == 72
    fields = key.state.rows_for(fn)
    stats = byte_progress.compare(b, native, fields)
    assert stats["relocation_qualified"] and len(f) == 111
    assert not key.state.operand_check(t, o, fn, a)[1]
    offsets = dispatch(t, o, fn, ops)
    destinations, slots, names = [], {}, {}
    placed = bytearray(b)
    for i, (x, k, s, add) in enumerate(f):
        assert k in (2, 4, 9) and add == TABLES.get(i, 0)-4, (i, k, add)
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
    data(t, o, fn, destinations)
    assert destinations[24] == 0x3d4f3c0 and destinations[59:61] == [0x459f78, 0x2f6fa30]
    assert slots["0x64e2fb8"] == 0x3406ed0 and slots["0x64e2580"] == 0x348e980
    assert destinations[3] == 0x30351a0 and destinations[7] == 0x32c8460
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
    assert len(children) == 23 and sum(r["qualified"] for r in children) == 15
    assert _strict_all(not r.get("bad_operands") for r in children)
    assert {r["target"] for r in children if r["qualified"]} >= {0x30351a0, 0x3d4f3c0, 0x32c8460}
    assert choose(functions, "10SpotMarket")[1][1] == b
    default = choose(functions, binary=False)[1]
    assert len(default[1]) == 7038 and default[1][0xa09:0xa0b] == b"\xff\x15"
    print("default config", len(default[1]), key.sha(default[1]))
    row = dict(start=a, end=t.fde[a], offset=0, component="foundation", dependency="vendored-crates",
               symbol="rmp-serde any_inner for TwapState (Perp/Spot body shared)",
               mangled=name, body_sha256=key.sha(b), target_body_sha256=key.sha(native),
               relocations=fields, destinations=destinations, got=slots, arms=offsets,
               unwind=frame, children=children, **stats)
    return b, dict(target_sha256=key.state.SHA, windows=[row], windows_total=1,
                   bytes_total=len(b), raw_equal_bytes=row["raw_equal_bytes"])


def comparable(doc):
    # Cargo hashes the paths to the scratch crates. Keep the original names
    # in the capture and ignore only symbol disambiguators between builds.
    def clean(s):
        s = re.sub(r"Cs[A-Za-z0-9]+_", "Cs_", s)
        s = re.sub(r"anon[.][0-9a-f]{32}[.]", "anon.", s)
        return re.sub(r"[.]llvm[.][0-9]+$", ".llvm", s)

    view = json.loads(json.dumps(doc))
    w, = view["windows"]
    w["mangled"] = clean(w["mangled"])
    names = {}
    for field in w["relocations"] + w["children"]:
        name = field["symbol"]
        field["symbol"] = clean(name)
        assert names.setdefault(clean(name), name) == name
    return view


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", nargs=3, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    assert __debug__ and len({d.resolve() for d in args.dirs}) == 3
    t = key.state.Target()
    print("node115", key.state.SHA)
    parent, site = 0x3739e40, 0x3739fa9
    assert t.fde[parent] == 0x373a1e5
    ins = key.tracker.instructions(t, parent)[site]
    assert ins.bytes[0] == 232 and key.visitors.rel(t, site+1) == A
    print(hex(parent), hex(site), ins.bytes.hex(), hex(A), hex(t.fde[A]))
    pool, doc = run(t, args.dirs[0])
    other, second = run(t, args.dirs[1])
    assert pool == other and comparable(doc) == comparable(second)
    obj, control = choose(load(args.dirs[2]))
    assert control[1] == pool
    errors = key.state.operand_check(t, obj, control, A)[1]
    assert [x for x, _ in errors] == [0x1771, 0x178c, 0x18df, 0x194b]
    print("swapped t/n keys", key.sha(control[1]), errors)
    for name, blob in [("bodies.bin", pool), ("census.json", json.dumps(doc, indent=2).encode()+b"\n")]:
        if args.write:
            (P/name).write_bytes(blob)
        saved = (P/name).read_bytes()
        if name == "census.json":
            assert comparable(json.loads(saved)) == comparable(doc)
        else:
            assert saved == blob
        print(name, key.sha(saved))
