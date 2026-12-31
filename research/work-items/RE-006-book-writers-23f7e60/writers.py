"""Bind Book, Levels and Slab calls on node #115. Run from repo root."""
from collections import Counter
from pathlib import Path
import json
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-006-book-fields-391a120'))
from fields import BASE, KEYS, census, digest, edge, literal, lookup, maps, path, rel


def builds(run, previous, cf, ct):
    wanted = {w['source']['body_sha256'] for w in previous}
    result = {}
    for kind in ('fde-wave3', 'serde-types'):
        root = Path(f'work/i90/{kind}-{run}/release/deps')
        for obj in sorted(root.glob('orderbook*-*.orderbook*.rcgu.o')):
            if obj.read_bytes()[:4] != b"\x7fELF":
                continue
            decoded = None
            for name, (_, _, body, rows) in BASE.functions(str(obj)).items():
                h = digest(body)
                if h not in wanted:
                    continue
                assert '9serialize' in name
                elf = BASE.parse(str(obj))
                fields = []
                for offset, k, idx, add in rows:
                    symbol, _, section, at, _ = elf['symbols'][idx]
                    symbol = symbol or elf["names"][section]
                    if k == 2:
                        assert elf['names'][section].startswith('.rodata')
                        symbol = elf['data'][section][at:].decode()
                    assert symbol and k in (2, 4) and add == -4
                    fields.append(dict(offset=offset, kind=k, width=4, addend=add, symbol=symbol))
                if len(body) in (552, 307):
                    payload, = [x for x in fields if "slab..Order" in x["symbol"]]
                    if "OrderB" in payload["symbol"]:
                        continue
                    assert "OrderA" in payload["symbol"]
                assert h not in result
                if decoded is None:
                    decoded = cf["census"].Obj(obj)
                fn, = [f for f in decoded.funcs if f[0] == name and f[1] == body]
                for w in previous:
                    if w["source"]["body_sha256"] == h:
                        cf["frame"](ct, decoded, fn, w["start"])
                result[h] = name, body, fields
    assert result.keys() == wanted and len(wanted) == 10
    return result


def length(t, a):
    return t.fde[a] - a if a in t.fde else 0


def calls(t, a, i):
    if t.read(a+i, 1) == b'\xe8':
        return rel(t, a+i+1)
    return None


def by_literal(t, context, skip=0, near=None):
    va, off, n, _ = t.sec['.rodata']
    b = t.raw[off:off+n]
    if near is not None:
        import re
        hits = [va + x.start() for x in re.finditer(re.escape(context), b)]
        d, = [x for x in hits if abs(x-near) < 4096]
        return d + skip
    assert b.count(context) == 1, context
    return va + b.index(context) + skip


def key_table(t, group):
    base = (0x642f918, 0x646e898)[group]
    table = {}
    for i, key in enumerate(KEYS):
        d = t.rel[base+16*i]
        assert t.read(base+16*i+8, 8) == struct.pack('<Q', len(key))
        assert t.read(d, len(key)) == key
        table[key.decode()] = d
    return table


def helpers(t, g, root):
    m = edge(t, root, (0x2f, 0x34)[g])
    a = edge(t, root, (0x62, 0x6a)[g])
    s = edge(t, root, (0x87, 0x93)[g])
    r = edge(t, m, 0x27c)
    u = lookup(t, 901, 0x1a2, r)
    small = lookup(t, (658, 626)[g], (0x230, 0x210)[g], r)
    string = lookup(t, (650, 532)[g], (0x13d, 0x144)[g], r)
    oid_b, = [x for x in t.bylen[998] if calls(t, x, 0x33) == a and
              length(t, calls(t, x, 0x209)) == 316 and length(t, calls(t, x, 0x16e)) == 312]
    oid_o = lookup(t, 777, 0x10d, edge(t, oid_b, 0x16e))
    cloid_o, = [x for x in t.bylen[350] if calls(t, x, 0xe5) == r and
                length(t, calls(t, x, 0x9e)) == 809]
    cloid_b, = [x for x in t.bylen[222] if calls(t, x, 0x2f) == m and
                t.read(rel(t, x+0x74), 13) == b'user_trackers']
    assert edge(t, cloid_b, 0x80) == s
    assert length(t, edge(t, cloid_b, 0x94)) == 1254
    print('helpers', g, *map(hex, (m, a, s, small, string, u, r, oid_b, oid_o, cloid_b, cloid_o)))
    return (m, a, s, small), (string, u, r), (oid_b, oid_o, cloid_b, cloid_o)


def field_writers(t, reader, keys, s, u):
    om, bm = maps(t, reader)
    of = lookup(t, 412, 0x11a, om)
    bf = lookup(t, 286, 0x10d, bm)
    named = []
    for key in ('last_trade_px', 'total_sz'):
        x, = [x for x in t.bylen[145] if rel(t, x+0x21) == keys[key] and calls(t, x, 0x36) == s]
        named.append(x)
    # Identify inline keys in the two compiled scalar shapes, not just the calls.
    scalars = []
    for n, offset, key in [(258, 0x6c, b'last_tra'), (243, 0x5d, b'total_sz')]:
        x, = [x for x in t.bylen[n] if calls(t, x, offset) == u and key in t.read(x, n)]
        scalars.append(x)
    return [of, *scalars], [bf, *named]


def predict(t, previous):
    plans = {}
    for g, root in enumerate((0x2c6bee0, 0x3c13960)):
        keys = key_table(t, g)
        (m, a, s, small), (string, u, r), (ob, oo, cb, co) = helpers(t, g, root)
        side = by_literal(t, (b'SideMapbook_orders', b'SideMapcalled `Result::unwrap()`')[g])
        wrapper = [] if g else [by_literal(t, b'BookOrdersBookOrderKey', near=keys['bod'])]
        lev = by_literal(t, (b'levelsPriorityKey', b'levelsinvalid fee')[g])
        if g:
            e, l, n = [by_literal(t, x, 6) for x in
                       (b'onfigsedvariant index', b'gationlraw_usduenum', b'tationninternal error: enter')]
        else:
            e, l, n = (t.rel[0x642f1e0+i] for i in (0, 16, 32))
        # Enumerate collector pairs on the ELF independently of the writers.
        pair = (692, 660)[g]
        levels = {x: lookup(t, 847, 0x17b, edge(t, x, (0x271, 0x263)[g]))
                  for x in t.bylen[(1658, 1589)[g]]
                  if calls(t, x, (0xae, 0xa8)[g]) == a and
                  length(t, calls(t, x, (0x271, 0x263)[g])) == pair}
        slabs = {x: lookup(t, 844, 0xc3, edge(t, x, 0x22b))
                 for x in t.bylen[844] if calls(t, x, 0x7e) == a and
                 length(t, calls(t, x, 0x22b)) == 552}
        for x, y in levels.items():
            assert edge(t, y, 0x225) == edge(t, y, 0x17b)
            assert edge(t, y, 0x203) == edge(t, x, (0x228, 0x218)[g])
        for x, y in slabs.items():
            assert edge(t, y, 0x22b) == edge(t, x, 0x22b)
            assert length(t, edge(t, x, 0xc3)) == 307
        # Both market specializations share their payload encoder in this format.
        vo = (0x642ee70, 0x6483bd8)[g]
        v, o = t.rel[vo], t.rel[vo+16]
        assert t.read(vo+8, 8) == t.read(vo+24, 8) == struct.pack('<Q', 1)
        named_order = lookup(t, (1210, 1111)[g], (0x77, 0x6e)[g], m)
        owned_order = lookup(t, (1821, 1537)[g], (0xea, 0x105)[g], u)
        assert edge(t, named_order, (0xae, 0xaa)[g]) == a
        assert edge(t, named_order, (0xce, 0xef)[g]) == small
        assert edge(t, owned_order, (0x14a, 0x164)[g]) == u
        print('entry', hex(vo), hex(v), hex(o), hex(named_order), hex(owned_order))
        for x, y in slabs.items():
            plans[edge(t, x, 0xc3)] = [m, v, s, small, m, o, s, named_order]
            plans[edge(t, y, 0xc3)] = [u, owned_order] + [r]*6
        print('collectors', g, *[f'{b:x}/{o:x}' for d in (levels, slabs) for b, o in sorted(d.items())])

        def bind(size, offset, candidates, plan):
            # A two-way permutation. Keep the lower-VA call as an explicit input.
            x, y = sorted(w['start'] for w in previous if w['end']-w['start'] == size and
                          (w['start'] >= 0x3000000) == g)
            first = edge(t, x, offset)
            assert len(set(candidates)) == 2 and first in candidates
            second, = set(candidates) - {first}
            plans[x], plans[y] = plan(None), plan(second)
            print('orientation', hex(x), hex(offset), hex(first), 'predict', hex(y), hex(second))
            return {first: x, second: y}

        lb = bind(443, 0x17d, levels, lambda c: [m, a, lev, s, c])
        lo = bind(557, 0x162, levels.values(), lambda c: [c, r, r, r])
        sb = bind(383, 0x9e, slabs, lambda c: [m, a, e, s, c, l, s, small, n, s, small])
        so = bind(672, 0x88, slabs.values(), lambda c: [c, u, u] + [r]*7)
        sides = {lookup(t, 368, 0xc1, lb[x]): lookup(t, 382, 0xc0, lo[y]) for x, y in levels.items()}
        for x, y in sides.items():
            assert edge(t, x, 0xc1) == edge(t, x, 0xe1)
            assert edge(t, y, 0xc0) == edge(t, y, 0xe0)
        orders = {sb[x]: so[y] for x, y in slabs.items()}
        if not g:
            orders = {lookup(t, 98, 0x33, b): lookup(t, 98, 0x33, o) for b, o in orders.items()}
        print('children', g, *[f'{b:x}/{o:x}' for d in (sides, orders) for b, o in sorted(d.items())])
        for spot in (False, True):
            if spot:
                literal(t, root, (0x102, 0x1062)[g], b'spot_books')
                books = edge(t, root, (0x139, 0x109b)[g])
                reader = (0x194c500, 0x31a8300)[g]
            else:
                literal(t, root, (0xb5, 0x100f)[g], b'perp_dexs')
                books = path(t, root, (0xec, 0x1048)[g], 0xec, 0xb4)
                reader = (0x1a31200, 0x3157750)[g]
            owned, named = edge(t, books, 0x25b), edge(t, books, 0xef)
            assert named == edge(t, books, 0x129) == edge(t, books, 0x22d)
            of, bf = field_writers(t, reader, keys, s, u)
            if not spot:
                bside = edge(t, named, 0xaf)
                bod = edge(t, named, (0x177, 0x16b)[g])
                print('perp inputs', hex(named), hex(bside), hex(bod))
            else:
                bside, = set(sides) - {bside}
                bod, = set(orders) - {bod}
            plans[owned] = [side, sides[bside], oo, co, keys['bod'], string, *wrapper,
                            orders[bod], keys['asset'], string, u, *of] + [r]*7
            plans[named] = [m, a, keys['halfs'], s, side, bside if spot else None,
                            keys['oid_to_key'], s, ob, keys['cloid_tracker'], s, cb, keys['bod'],
                            s, *wrapper, bod if spot else None, keys['asset'], s, small, *bf]
    return plans


def main():
    assert __debug__
    t = census.Target()
    print('target', census.SHA)
    previous = json.loads((HERE/'previous.json').read_bytes())
    plans = predict(t, previous)
    assert len(plans) == len(previous) == 32
    cf = runpy.run_path(str(ITEMS/'RE-006-twap-duration-391ac90/writers.py'))
    ct = cf['Target']()
    built = builds('a', previous, cf, ct)
    assert built == builds('b', previous, cf, ct)
    compare = census.byte_progress.compare
    records, blob, stats = [], bytearray(), Counter()
    for w in previous:
        a, end = w['start'], w['end']
        assert t.fde[a] == end and 0x1400000 <= a < 0x559ac10
        target = t.read(a, end-a)
        assert digest(target) == w['target_body_sha256']
        name, body, fields = built[w['source']['body_sha256']]
        src = w['source']
        assert Path(src['path']).read_bytes()[src['offset']:src['offset']+len(body)] == body
        old = json.loads(Path(w['relocations']['path']).read_bytes())
        for key in w['relocations']['pointer']:
            old = old[key]
        assert [(f['offset'], f['kind'], f['addend']) for f in old] == [
            (f['offset'], f['kind'], f['addend']) for f in fields]
        before = compare(body, target, fields)
        assert before['relocation_qualified']
        out, masks = bytearray(body), []
        for f, d in zip(fields, plans[a], strict=True):
            i = f['offset']
            assert out[i:i+4] == bytes(4)
            if f['kind'] == 2:
                text = f['symbol'].encode()
                assert text and t.read(d, len(text)) == text
                stats['PC32'] += 1
            else:
                assert body[i-1] == 0xe8
                if d is None:
                    masks.append(f)
                    continue
                assert d in t.fde
                stats['PLT32'] += 1
            struct.pack_into('<i', out, i, d + f['addend'] - a - i)
        result = compare(out, target, masks)
        assert result['relocation_qualified'] and result['raw_equal'] == (not masks)
        for f in masks:
            assert not compare(out, target, [x for x in masks if x != f])['relocation_qualified']
        for i in range(len(out)):
            if any(f['offset'] <= i < f['offset']+4 for f in masks):
                continue
            out[i] ^= 1
            assert not compare(out, target, masks)['relocation_qualified']
            out[i] ^= 1
            stats['flips'] += 1
        for bad in (out[:-1], out+b'\0'):
            try:
                compare(bad, target, masks)
            except ValueError as exc:
                assert 'extent' in str(exc)
                stats['lengths'] += 1
            else:
                raise AssertionError('bad length')
        for x in plans:
            if x != a and length(t, x) == len(out):
                assert not compare(out, t.read(x, len(out)), masks)['relocation_qualified']
                stats['swaps'] += 1
        stats.update(raw=before['raw_equal_bytes'], placed=result['raw_equal_bytes'],
                     exact=int(result['raw_equal']), masks=len(masks), total=len(out))
        print(hex(a), hex(end), before['raw_equal_bytes'], result['raw_equal_bytes'],
              len(out), *['-' if x is None else hex(x) for x in plans[a]])
        records.append(dict(start=a, end=end, symbol=name, fields=fields, destinations=plans[a],
                            source_offset=len(blob), source_body_sha256=digest(out),
                            relocations=masks, before=before, after=result))
        blob.extend(out)
    print(json.dumps(stats, sort_keys=True))
    doc = dict(target_sha256=census.SHA, records=records, totals=stats)
    for filename, data in [('placed.bin', blob), ('comparison.json', (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/filename).write_bytes(data)
        assert (HERE/filename).read_bytes() == data
    if '--register' in sys.argv:
        assert HERE.parent == ITEMS.resolve()
        update = runpy.run_path(str(ITEMS/'RE-010-i3919-exchange-decoder-links/rebuild.py'))['update_registry']
        update.__globals__['REL'] = str(ITEMS/HERE.name)
        done, skipped = update(previous, records)
        assert len(done) == 32 and not skipped


if __name__ == '__main__':
    main()
