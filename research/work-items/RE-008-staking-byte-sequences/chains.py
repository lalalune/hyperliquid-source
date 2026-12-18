"""Check the copied-byte visitors through the Expected formatter and literal."""
import argparse
import json
import struct
from pathlib import Path

from census import HERE, CASES, collect, matches, rel, sha, state, unwind


def index(folder):
    functions = {}
    objects = {}
    for path in sorted(folder.glob("*rcgu.o.rcgu.o")):
        o = state.Obj(path)
        for fn in o.funcs:
            if len(fn[1]) in (16, 25, 114, 125, 131, 154, 705):
                functions.setdefault(fn[0], []).append((o, fn))
        for s in o.st.iter_symbols():
            if s["st_info"]["type"] == "STT_OBJECT" and isinstance(s["st_shndx"], int) and s.name:
                objects[s.name] = o, s
    return functions, objects


def label(o, s):
    return s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")


def body(t, a, fn):
    name, b, rr, _, pos = fn
    assert not pos and t.fde[a] == a + len(b)
    assert all(k in (2, 4, 9) and add == -4 and b[x:x+4] == bytes(4)
               for x, k, _, add in rr)
    raw = t.read(a, len(b))
    masks = [dict(offset=x) for x, *_ in rr]
    ok = matches(b, raw, masks)
    if ok:
        assert not matches(b, t.read(a+1, len(b)), masks)
        assert not matches(b[:-1], raw, masks)
        assert not matches(bytes([b[0]^1])+b[1:], raw, masks)
        for m in masks:
            assert not matches(b, raw, [n for n in masks if n != m])
    return dict(start=hex(a), length=len(b), symbol=name, object_sha=sha(b),
                target_sha=sha(raw), raw_equal=sum(x==y for x,y in zip(b,raw)),
                qualified=ok, fields=[[x,k,hex(rel(t,a+x))] for x,k,_,_ in rr])


def trace(t, funcs, objects, a, symbol):
    assert len(funcs.get(symbol, [])) == 1, symbol
    (o, fn), = funcs[symbol]
    helper = body(t, a, fn)
    assert helper["qualified"]
    (x, k, s, _), *rest = fn[2]
    assert [k for _,k,_,_ in rest] == [9,2,2,4]
    assert k == 2 and x == (35 if len(fn[1]) == 114 else 39)
    # Follow the other four operands of the invalid_type helper too.
    support = []
    for offset, kind, sym, addend in rest:
        address = rel(t, a + offset)
        if kind == 9:
            address = t.rel[address]
        if address in t.fde:
            key = label(o, sym)
            assert len(funcs.get(key, [])) == 1, key
            (_, linked), = funcs[key]
            support.append(body(t, address, linked))
        else:
            assert kind == 2
            obj = o
            if sym["st_shndx"] == "SHN_UNDEF":
                obj, sym = objects[sym.name]
            pos = sym["st_value"] + addend + 4
            template = obj.bytes(sym["st_shndx"])[pos:pos+sym["st_size"]]
            assert template.startswith(b"\x0einvalid type: ") and template.endswith(b"\x00")
            assert t.read(address, len(template)) == template
    assert len(support) == 3 and all(fn["qualified"] for fn in support)
    v = rel(t, a+x)
    if s["st_shndx"] == "SHN_UNDEF":
        o, s = objects[s.name]
    j, p = s["st_shndx"], s["st_value"]
    shape = o.bytes(j)[p:p+24]
    assert not any(v+i in t.rel for i in (0, 8, 16))
    assert not any(p+i in o.relocs[j] for i in (0, 8, 16))
    assert shape == t.read(v,24) == struct.pack("<QQQ", 0, 0, 1)
    k, method, add = o.relocs[j][p+24]
    assert k == 1 and add == 0
    fmt = t.rel[v+24]
    name = label(o, method)
    assert len(funcs.get(name, [])) == 1, name
    (fo, ff), = funcs[name]
    formatter = body(t, fmt, ff)
    (y, kind, literal, add), = ff[2]
    assert y == 14 and kind == 2
    def length(b):
        assert len(b)==25 and b[18]==0xba and b[23:]==b"\xff\xe0"
        return struct.unpack_from("<I", b, 19)[0]
    size = length(ff[1])
    if literal["st_shndx"] == "SHN_UNDEF":
        fo, literal = objects[literal.name]
    start = literal["st_value"] + add + 4
    source = fo.bytes(literal["st_shndx"])[start:start+size]
    addr = rel(t, fmt+y)
    target = t.read(addr, length(t.read(fmt,25)))
    assert len(source) == size
    if source == target:
        assert source != bytes([target[0] ^ 1]) + target[1:]
        assert source != t.read(addr+1, size)
        assert source != target[:-1]
    return dict(support=support, template=template.hex(), helper=helper, vtable=hex(v), formatter=formatter, literal=hex(addr),
                built=source.decode(), expected=target.decode())


def run(t, v, g):
    db = index(v), index(g)
    visitors = collect(t, v)
    visitors.update(collect(t, g, epoch=True))
    rows = {}
    roots = []
    support = {}
    for case in CASES:
        a, _, _, name, _ = case
        obj, fn = visitors[name]
        root = body(t, a, fn)
        assert root["qualified"]
        roots.append(root)
        unwind(t, a, obj, fn[3])
        for off, k, s, _ in fn[2]:
            h = rel(t, a+off)
            if k != 4 or h not in t.fde or t.fde[h]-h not in (114,125,131):
                continue
            assert fn[1][off-1] == 0xe8
            chain = trace(t, *db[name=="EpochTracker"], h, label(obj, s))
            for helper in chain.pop("support"):
                assert support.setdefault(("g-" if name == "EpochTracker" else "v-") + helper["start"], helper) == helper
            row = rows.setdefault(hex(h), dict(**chain, calls=[]))
            assert all(row[k]==value for k,value in chain.items())
            row["calls"].append([hex(a),hex(a+off-1)])
    return dict(target=state.SHA, roots=roots, support=support, chains=rows)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("vote", type=Path)
    p.add_argument("global_votes", type=Path)
    p.add_argument("--baseline", action="store_true")
    p.add_argument("--write", action="store_true")
    args = p.parse_args()
    if not __debug__:
        raise RuntimeError("assertions required")
    t = state.Target()
    print(state.SHA)
    data = run(t, args.vote, args.global_votes)
    rows = data["chains"]
    assert len(data["roots"]) == 10
    assert sum(len(r["calls"]) for r in rows.values()) == 36
    assert len({f["start"] for f in data["support"].values()}) == 5
    assert len(rows) == 27 and len({r["vtable"] for r in rows.values()}) == 27
    assert len({r["formatter"]["start"] for r in rows.values()}) == 23
    failures = set()
    for a, r in rows.items():
        if r["built"] != r["expected"] or not r["formatter"]["qualified"]:
            failures.add(a)
        print(a, r["vtable"], r["formatter"]["start"], r["built"], "=>", r["expected"])
    if args.baseline:
        assert failures == {"0x27274f0", "0x27269f0", "0x2728570", "0x35fe3c0",
                            "0x35fe640", "0x3601330", "0x2d46740", "0x4524ba0"}
    else:
        assert not failures
        baseline = json.loads((HERE / "before.json").read_bytes())
        for old, new in zip(baseline["roots"], data["roots"], strict=True):
            assert old["object_sha"] == new["object_sha"]
            assert old["fields"] == new["fields"]
        for a, r in rows.items():
            old = baseline["chains"][a]
            assert old["calls"] == r["calls"]
            assert old["helper"]["object_sha"] == r["helper"]["object_sha"]
        assert "L1ValidatorStakes" in rows["0x2d46740"]["helper"]["symbol"]
        assert "NRounds" in rows["0x4524ba0"]["helper"]["symbol"]
    print("calls", sum(len(r["calls"]) for r in rows.values()), "failed chains", len(failures))
    result = HERE / ("before.json" if args.baseline else "after.json")
    content = json.dumps(data, indent=2) + "\n"
    if args.write:
        result.write_text(content)
    assert result.read_text() == content
    print(result.name, sha(content.encode()))
