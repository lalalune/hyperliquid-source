"""RE-006. Rebuild the optional time-in-force and order ID fields on #115."""
from collections import Counter
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
PACKET = str(ITEMS/HERE.name)
PREFIX = 'node115-re006-book-fields-json-'
sys.path.insert(0, str(ITEMS/'RE-006-book-payload-51953f0'))
from payload import CF, census, digest, edge, matches, place, rel, symbol

TIF, OID = 0x260cdc0, 0x44f43f0
SITES = {TIF: ('13time_in_force', 283), OID: ('8order_id', 193)}


def assignments(t):
    for a, off, k, key, member in [(0x25dc2b0, 0x4b4, 0x4a8, b't', 0x10d),
                                   (0x25dd560, 0x3af, 0x3a1, b'tif', 0xa5)]:
        assert edge(t, a, off) == TIF
        assert t.read(a+k-10, 10) == bytes.fromhex('0fb68b') + struct.pack('<I', member) + bytes.fromhex('488d35')
        assert t.read(a+off-5, 5) == b'\xba' + struct.pack('<I', len(key))
        assert t.read(rel(t, a+k), len(key)) == key
        print('caller', hex(a), hex(off), hex(member), hex(rel(t, a+k)), key)
    for a in [0x449a510, 0x4499740]:
        assert edge(t, a, 0x2ad) == OID
        assert t.read(a+0x2a3, 7) == bytes.fromhex('488bb3f0000000')
        print('caller', hex(a), '0x2ad 0xf0')
    assert t.read(TIF+0x56, 5) == bytes.fromhex('80fb057529')
    assert t.read(TIF+0x73, 7) == bytes.fromhex('c70401') + b'null'
    # Read each destination from disjoint users, then check both helper edges.
    tif = {i: rel(t, 0x25dc2b0+j) for i, j in [
        (0x18, 0x424), (0xb1, 0x521), (0xba, 0x536), (0xc1, 0x53d),
        (0xcc, 0x548), (0xe4, 0x566), (0x10b, 0x58d)]}
    tif[0x88] = edge(t, 0x2598f40, 0x2fc)
    oid = {}
    for i, j in [(0x21, 0x21), (0x84, 0x89), (0x8d, 0x92), (0x94, 0x99),
                 (0x9f, 0xa4), (0xb7, 0xbc)]:
        oid[i] = rel(t, 0x44f44c0+j)
        assert oid[i] == rel(t, 0x44f4ba0+j)
    oid[0x5b] = edge(t, 0x4498c50, 0x33a)
    oid[0x17] = 0x7d0929
    assert t.read(oid[0x17], 10) == b'oownership'
    for plan, loc, msg, syn, panic in [
            (tif, 0xc1, 0xba, 0xb1, 0xcc), (oid, 0x94, 0x8d, 0x84, 0x9f)]:
        assert t.read(plan[msg], 40) == b'internal error: entered unreachable code'
        assert struct.unpack('<QQII', t.read(plan[loc], 24)) == (0, 59, 664, 42)
        assert t.read(t.rel[plan[loc]], 59).endswith(b'/serde_json/src/ser.rs')
        for i, dest in [(syn, 0x5c54800), (panic, 0x1680e60)]:
            assert t.read(plan[i], 8) == bytes(8) and t.rel[plan[i]] == dest and dest in t.fde
    return {TIF: tif, OID: oid}


def compare(t, ct, run, plans):
    folder = Path('work/i149/paired')/run/'x86_64-unknown-linux-gnu/release/deps'
    obj_path, = folder.glob('trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o')
    obj = census.Obj(obj_path)
    fs = {fn[0]: fn for fn in obj.funcs}
    raw, blob, records = bytearray(), bytearray(), []
    for a, (pattern, n) in SITES.items():
        fn, = [fn for fn in obj.funcs if '4book'+pattern in fn[0]]
        body, rows = fn[1], census.rows_for(fn)
        assert len(body) == n == t.fde[a]-a
        assert list(matches(t, body, fn[2])) == [a]
        assert not census.operand_check(t, obj, fn, a)[1]
        CF['frame'](ct, obj, fn, a)
        target = t.read(a, n)
        before = census.byte_progress.compare(body, target, rows)
        assert before['relocation_qualified'] and len(rows) == 8
        plan = plans[a]
        out = place(body, a, rows, plan)
        assert out == target
        print('full', hex(a), fn[0], before['raw_equal_bytes'], n, digest(out))
        for row, (i, kind, s, _) in zip(rows, fn[2], strict=True):
            d = plan[i]
            assert place(body, a, rows, plan | {i: d+1}) != target
            name = symbol(obj, s)
            row.update(symbol=name, destination=d)
            if kind == 4:
                assert edge(t, a, i-1) == d
                helper = fs[name.removeprefix("unlikely.")]
                pool = list(matches(t, helper[1], helper[2]))
                row.update(source_size=len(helper[1]), target_size=t.fde[d]-d,
                           matches_outside_relocations=d in pool)
                if a == OID and i == 0x5b:
                    assert len(pool) == 7 and d in pool
                    for alt in pool:
                        assert (place(body, a, rows, plan | {i: alt}) == target) == (alt == d)
                    print('u64 candidates', [hex(x) for x in pool])
            if kind == 9:
                row['relative'] = t.rel[d]
            print(hex(i), kind, hex(d), row.get('source_size'), row.get('target_size'))
        for i in range(n):
            assert not census.byte_progress.compare(CF['flip'](out, i), target, [])['relocation_qualified']
        for bad in (out[:-1], out+b'\0'):
            try:
                census.byte_progress.compare(bad, target, [])
            except ValueError as exc:
                assert 'extent' in str(exc)
            else:
                raise AssertionError('extent')
        records.append(dict(start=a, end=a+n, symbol=fn[0], before=before, fields=rows,
                            offset=len(blob), raw_sha256=digest(body), placed_sha256=digest(out)))
        raw.extend(body)
        blob.extend(out)
    return bytes(raw), bytes(blob), dict(target_sha256=census.SHA, records=records)


def main():
    assert __debug__
    print('RE-006 #3915', census.SHA)
    t, ct = census.Target(), CF['Target']()
    plans = assignments(t)
    raw, blob, doc = compare(t, ct, 'a', plans)
    assert (raw, blob, doc) == compare(t, ct, 'b', plans)
    windows = []
    for r in doc['records']:
        a = r['start']
        label = 'Optional Tif field' if a == TIF else 'BookOrder ID field'
        windows.append(dict(id=PREFIX+f'{a:x}', label=f'{label} in pretty JSON ({a:#x})',
            component='orderbook', target='node115', start=a, end=r['end'],
            target_body_sha256=digest(t.read(a, r['end']-a)), source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE, two direct callers and matching Rust STT_FUNC with CFI',
            source=dict(path=PACKET+'/bodies.bin', encoding='binary', offset=r['offset'],
                        body_sha256=r['placed_sha256']), evidence=PACKET+'/README.md', relocations=None))
    fields = [f for r in doc['records'] for f in r['fields']]
    print('equal', sum(r['before']['raw_equal_bytes'] for r in doc['records']), len(blob), digest(blob))
    print('RELA', sorted(Counter(f['type'] for f in fields).items()))
    print('controls', len(blob), 'bit flips, 4 lengths, 16 shifted destinations, 6 other integer writers')
    for path, data in [('raw.bin', raw), ('bodies.bin', blob), ('records.json', doc),
                       ('windows.json', dict(target=dict(sha256=census.SHA), windows=windows))]:
        if isinstance(data, dict):
            data = (json.dumps(data, indent=1, sort_keys=True)+'\n').encode()
        if '--write' in sys.argv:
            (HERE/path).write_bytes(data)
        assert (HERE/path).read_bytes() == data
    if '--register' in sys.argv:
        assert HERE.parent == ITEMS.resolve()
        register = runpy.run_path(str(ITEMS/'RE-006-node115-orderbook-hyperliquidity-points/register.py'))['main']
        register.__globals__.update(PACKET=PACKET, PREFIX=PREFIX)
        register()


if __name__ == '__main__':
    main()
