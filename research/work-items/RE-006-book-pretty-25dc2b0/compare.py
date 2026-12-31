"""Static comparison for the shared pretty BookOrder body in node #115."""
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
PACKET = str(ITEMS / HERE.name)
PREFIX = "node115-re006-book-pretty-"
sys.path.insert(0, str(ITEMS / "RE-006-book-payload-51953f0"))
from payload import CF, census, digest, edge, matches, place, rel, symbol

A = 0x25dc2b0
N = 1881


def prior(t, slug, file, a, offset, fields=None):
    folder = ITEMS / slug
    n = t.fde[a] - a
    b = (folder / file).read_bytes()[offset:offset+n]
    rows = []
    if fields:
        name, idx = fields
        rows = json.loads((folder / name).read_bytes())["records"][idx]["relocations"]
        assert rows
    check = census.byte_progress.compare(b, t.read(a, n), rows)
    assert check["relocation_qualified"] and (rows or b == t.read(a, n))
    print("prior", hex(a), slug, offset, check["raw_equal_bytes"], n, len(rows))
    return b


def destinations(t):
    # Previously placed Entry callers, including the occupied variant call.
    for va, off in [(0x2404b10, 1036), (0x2405200, 1923)]:
        b = prior(t, "RE-006-book-json-23f91c0", "placed.bin", va, off)
        assert b[0x172] == 0xe8 and edge(t, va, 0x172) == A
        assert va + 0x177 + struct.unpack_from("<i", b, 0x173)[0] == A

    key = 0x26077c0
    # Identify the nested entry by its key writer and two further calls.
    core, = [a for a in t.bylen[1850] if rel(t, a+0x15) == key
             and rel(t, a+0x2a1) == 0x260c1a0 and rel(t, a+0x2c1) == 0x260cee0]
    assert edge(t, core, 0x2a0) == 0x260c1a0 and edge(t, core, 0x2c0) == 0x260cee0
    print("core", [hex(a) for a in t.bylen[1850]], hex(core))
    digits = edge(t, core, 0x4cd)
    size = edge(t, core, 0x1c1)
    rate = 0x243bf10
    address = edge(t, core, 0x364)
    end = edge(t, core, 0x512)
    reserve = edge(t, core, 0x577)
    tif = edge(t, 0x25dd560, 0x3af)
    oid = edge(t, 0x25dd560, 0x246)
    assert edge(t, oid, 0x60) == digits
    assert edge(t, oid, 0x1a) == edge(t, tif, 0x17) == key
    assert edge(t, 0x25dd560, 0x3df) == end
    assert edge(t, address, 0xab) == edge(t, tif, 0xe3) == reserve
    for group, d, off in [
        ("json-compound-writers", key, 520), ("sort-reverse", reserve, 2354),
        ("json-bytes-number", rate, 322), ("json-bytes-number", digits, 643),
        ("json-bytes-number", size, 2130), ("json-serializer-ends", end, 660),
    ]:
        prior(t, "RE-002-node115-"+group+"-link", "linked-code.bin", d, off)
    prior(t, "RE-006-book-fields-260cdc0", "bodies.bin", tif, 0)
    prior(t, "RE-010-alt-action-serializers", "bodies.bin", oid, 387273, ("comparison.json", 882))
    prior(t, "RE-008-node115-consensus-number-fields", "hex.bin", address, 940, ("hex.json", 4))

    plan = dict.fromkeys([0x6c, 0x10f, 0x1b1, 0x23c, 0x2e4, 0x389, 0x424], key)
    plan.update({0xb7: digits, 0x15a: digits, 0x286: size, 0x32e: size, 0x3d6: rate,
                 0x48c: address, 0x4b5: tif, 0x4d8: core, 0x4f8: oid, 0x505: end})
    plan.update(dict.fromkeys([0x566, 0x58d, 0x5b1, 0x5d2, 0x5f3, 0x618, 0x63c,
                               0x661, 0x685, 0x6aa, 0x6ce, 0x6f3, 0x717, 0x73c], reserve))
    for i, j in [(0x521, 0x538), (0x536, 0x54e), (0x53d, 0x555), (0x548, 0x560),
                 (0x74f, 0x730), (0x755, 0x736)]:
        plan[i] = rel(t, core+j)
    for i, line, column in [(0x53d, 664, 42), (0x74f, 2022, 9)]:
        loc = plan[i]
        assert struct.unpack("<QQII", t.read(loc, 24)) == (0, 59, line, column)
        assert t.read(t.rel[loc], 59).endswith(b"/serde_json/src/ser.rs")
    for i, d in [(0x521, 0x5c54800), (0x548, 0x1680e60), (0x755, 0x1681da0)]:
        assert t.read(plan[i], 8) == bytes(8) and t.rel[plan[i]] == d and d in t.fde
    slot = rel(t, core+0x14c)
    dynamic = subprocess.check_output(["readelf", "-rW", "artifacts/node/115/hl-node"], text=True)
    assert any(line.startswith(f"{slot:016x} ") and "GLOB_DAT" in line and " memcpy@" in line
               for line in dynamic.splitlines())
    plan.update(dict.fromkeys([0xe5, 0x188, 0x2b4, 0x35c, 0x404], slot))
    v, off, n, _ = t.sec[".rodata"]
    pool = t.raw[off:off+n]

    def unique(context):
        assert pool.count(context) == 1
        return v + pool.index(context)

    text = b"pnirresting_szOorig_szPpriority_rateuctimestampsz"
    base = unique(text)
    for i, prefix in [(0x5f, b"p"), (0x102, b"n"), (0x1a4, b"i"), (0x22f, b"rr"),
                      (0x2d7, b"O"), (0x37c, b"P"), (0x417, b"u"), (0x4cb, b"ct")]:
        plan[i] = base + text.index(prefix)
    plan[0x4a8] = unique(b"ttakeProfitLimitSstopMarket")
    plan[0x4eb] = unique(b"ooidfield index 0 <= i < 2tuple struct PerpCoin")
    assert plan[0x4a8] == rel(t, core+0xc4) and plan[0x4cb] == rel(t, core+0x2eb)
    return plan


def compare(t, ct, plan, run):
    folder = Path("work/i151/paired") / run / "x86_64-unknown-linux-gnu/release/deps"
    path, = folder.glob("trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o")
    obj = census.Obj(path)
    fs = {fn[0]: fn for fn in obj.funcs}
    variants = sorted(n for n in fs if "BookOrder$LT$" in n and "6pretty17h" in n)
    assert len(variants) == 2
    target = t.read(A, N)
    results = []
    for name in variants:
        fn = fs[name]
        raw, rows = fn[1], census.rows_for(fn)
        assert len(raw) == N == t.fde[A]-A
        assert list(matches(t, raw, fn[2])) == [A]
        counts, bad, literals = census.operand_check(t, obj, fn, A)
        assert not bad
        print(run, name, counts, literals)
        CF["frame"](ct, obj, fn, A)
        before = census.byte_progress.compare(raw, target, rows)
        assert before["relocation_qualified"]
        out = place(raw, A, rows, plan)
        assert out == target
        print("full", hex(A), before["raw_equal_bytes"], N, digest(raw), digest(out))
        for row, (i, kind, sym, _) in zip(rows, fn[2], strict=True):
            d = plan[i]
            s = symbol(obj, sym)
            row.update(symbol=s, destination=d)
            if kind == 4:
                assert edge(t, A, i-1) == d
                helper = fs[s.removeprefix("unlikely.")]
                row.update(local=len(helper[1]), target=t.fde[d]-d,
                           qualifies=d in matches(t, helper[1], helper[2]))
            if kind == 2 and i in [0x53d, 0x74f]:
                row["local_location"] = obj.bytes(sym["st_shndx"]).hex()
                row["target_location"] = t.read(d, 24).hex()
            if kind == 9:
                assert (s == "memcpy") == (i in (0xe5, 0x188, 0x2b4, 0x35c, 0x404))
                row["relative"] = t.rel.get(d)
            if not results and run == "a":
                print(hex(i), kind, hex(d), row.get("local"), row.get("target"), row.get("qualifies"))
        results.append((raw, out, rows, before))
    first, second = results
    assert first[:2] == second[:2] and first[3] == second[3]
    return first, dict(symbols=variants, fields=first[2], twin_fields=second[2])


def main():
    assert __debug__
    t, ct = census.Target(), CF["Target"]()
    print("RE-006 #3915", census.SHA)
    plan = destinations(t)
    pair = compare(t, ct, plan, "a")
    assert pair == compare(t, ct, plan, "b")
    (raw, body, rows, before), record = pair
    target = t.read(A, N)
    for i, d in plan.items():
        assert place(raw, A, rows, plan | {i: d+1}) != target
    for i, j in [(0xb7, 0x286), (0x3d6, 0xb7), (0x5f, 0x102), (0x4b5, 0x4f8)]:
        assert place(raw, A, rows, plan | {i: plan[j], j: plan[i]}) != target
    for i in range(N):
        assert not census.byte_progress.compare(CF["flip"](body, i), target, [])["relocation_qualified"]
    for bad in [body[:-1], body+b"\0"]:
        try:
            census.byte_progress.compare(bad, target, [])
        except ValueError as e:
            assert "extent" in str(e)
        else:
            raise AssertionError("extent")
    print("RELA", sorted(Counter(r["type"] for r in rows).items()))
    print("rejected", len(plan), "shifts, 4 swaps,", N, "flips, 2 lengths")
    record.update(start=A, end=A+N, before=before, raw_sha256=digest(raw), placed_sha256=digest(body))
    window = dict(id=PREFIX+f"{A:x}", label="Pretty JSON BookOrder in both occupied Entry writers (0x25dc2b0)",
                  component="orderbook", target="node115", start=A, end=A+N,
                  target_body_sha256=digest(target), source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE, two registered Entry callers, Rust STT_FUNC and CFI",
                  source=dict(path=PACKET+"/bodies.bin", encoding="binary", offset=0,
                              body_sha256=digest(body)), evidence=PACKET+"/README.md", relocations=None)
    for file, data in [("raw.bin", raw), ("bodies.bin", body),
                       ("records.json", dict(target_sha256=census.SHA, records=[record])),
                       ("windows.json", dict(target=dict(sha256=census.SHA), windows=[window]))]:
        if isinstance(data, dict):
            data = (json.dumps(data, indent=1, sort_keys=True)+"\n").encode()
        if "--write" in sys.argv:
            (HERE/file).write_bytes(data)
        assert (HERE/file).read_bytes() == data
    if "--register" in sys.argv:
        assert HERE.parent == ITEMS.resolve()
        register = runpy.run_path(str(ITEMS/"RE-006-node115-orderbook-hyperliquidity-points/register.py"))["main"]
        register.__globals__.update(PACKET=PACKET, PREFIX=PREFIX)
        register()


if __name__ == "__main__":
    main()
