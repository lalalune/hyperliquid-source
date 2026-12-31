"""Place the two 862-byte BookOrder pretty-JSON writers against #115."""
from collections import Counter
from itertools import product
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
PACKET = str(ITEMS/HERE.name)
PREFIX = 'node115-re006-book-order-json-'
sys.path.insert(0, str(ITEMS/'RE-006-book-payload-51953f0'))
from payload import BASE, CF, census, digest, edge, matches, place, rel, symbol

PAIRS = [(0x4219310, 0x449a510), (0x4219690, 0x4499740)]
N = 862


def assignments(t):
    # Use a sibling core and the Relationships writer for shared operands.
    core = 0x449b200
    fixed = {i: rel(t, core+j) for i, j in [
        (0x126, 0x151), (0x153, 0x144), (0x1fc, 0x18a), (0x27c, 0x79),
        (0x2bb, 0x368), (0x2d7, 0x384), (0x301, 0x3b1), (0x314, 0x3cb),
        (0x31b, 0x3d2), (0x326, 0x3dd), (0x341, 0x3f8), (0x354, 0x454),
        (0x35a, 0x45a)]}
    fixed[0x59] = rel(t, edge(t, core, 0x1cd)+0xed)
    fixed[0x264] = edge(t, 0x44c3750, 0x12b)
    assert fixed[0x264] == 0x3ee7590
    for i, va, text in [(0xe4, 0x7d0933, b'nnet_ledger_change'),
                        (0x119, 0x7d098d, b'iamaxFeePerGas'),
                        (0x18d, 0x7d112e, b'Oorig_szPpriority_rateuoid')]:
        assert t.read(va, len(text)) == text
        fixed[i] = va
    fixed[0x1c6], fixed[0x1ef] = fixed[0x18d]+8, fixed[0x18d]+22
    assert b''.join(t.read(fixed[i], 1) for i in
                    (0x59, 0xe4, 0x119, 0x153, 0x18d, 0x1c6, 0x1ef, 0x27c)) == b'pnirOPut'
    for i, dest in [(0x2d7, 0x5c54800), (0x326, 0x1680e60), (0x35a, 0x1681da0)]:
        assert t.read(fixed[i], 8) == bytes(8) and t.rel[fixed[i]] == dest and dest in t.fde
    for i, loc in [(0x31b, (664, 42)), (0x354, (2022, 9))]:
        ptr, size, line, col = struct.unpack('<QQII', t.read(fixed[i], 24))
        assert ptr == 0 and (line, col) == loc
        assert t.read(t.rel[fixed[i]], size).endswith(b'/serde_json/src/ser.rs')
    assert t.read(fixed[0x314], 40).startswith(b'internal error')

    def pool(n, key, value, child_size):
        result = []
        for a in t.bylen[n]:
            d = rel(t, a+value)
            if rel(t, a+key) != fixed[0x1fc] or t.fde.get(d) != d+child_size:
                continue
            assert edge(t, a, key-1) == fixed[0x1fc] and edge(t, a, value-1) == d
            print('candidate', n, hex(a), hex(d), child_size)
            result.append(a)
        return result

    prev = pool(221, 0xc, 0x4c, 434)
    size = [a for a in pool(251, 0x12, 0x50, 322) if edge(t, a, 0x4f) == 0x4301950]
    fixed[0x1d3], = pool(232, 0xc, 0x4f, 427)
    fixed[0x289], = pool(233, 0xc, 0x73, 470)
    oid, = [a for a in pool(193, 0x21, 0x5b, 434) if edge(t, a, 0x5a) == 0x37be790]
    assert t.read(rel(t, oid+0x17), 1) == b'o'
    fixed[0x2ae] = oid
    cores = [a for a in pool(201, 0x21, 0x5b, 1118) if t.read(rel(t, a+0x17), 1) == b'c']
    assert len(prev) == len(size) == len(cores) == 2
    return [fixed | {0x69: p, 0xf1: p, 0x160: s, 0x19a: s, 0x29a: c}
            for p, s, c in product(prev, size, cores)]


def objects(run):
    folder = Path('work/i148/order')/run/'x86_64-unknown-linux-gnu/release/deps'
    paths = sorted(folder.glob('trading_state_encoders_one-*.trading_state_encoders_one.*.rcgu.o'))
    assert len(paths) == 16
    return {n: (f, b, rows) for f in paths for n, (_, _, b, rows) in BASE.functions(str(f)).items()}


def compare(t, ct, fs, plans):
    names = sorted(n for n, (_, b, _) in fs.items()
                   if 'book..BookOrder$' in n and '9serialize' in n and len(b) == N)
    assert len(names) == 2
    bodies = []
    for name in names:
        obj = census.Obj(fs[name][0])
        fn, = [f for f in obj.funcs if f[0] == name]
        raw, rows = fn[1], census.rows_for(fn)
        for row, (_, _, s, _) in zip(rows, fn[2], strict=True):
            row['symbol'] = symbol(obj, s)
        assert set(matches(t, raw, fs[name][2])) == {a for _, a in PAIRS}
        for _, a in PAIRS:
            CF['frame'](ct, obj, fn, a)
            assert not census.operand_check(t, obj, fn, a)[1]
        bodies.append((raw, rows))
    raw, rows = bodies[0]
    assert raw == bodies[1][0]
    def layout(fields):
        return [(r['offset'], r['type'], r['addend']) for r in fields]
    assert layout(rows) == layout(bodies[1][1])
    records = []
    blob = bytearray()
    for parent, a in PAIRS:
        assert t.fde[a] == a+N and edge(t, parent, 0x172) == a
        target = t.read(a, N)
        before = census.byte_progress.compare(raw, target, rows)
        assert before['relocation_qualified']
        trials = [place(raw, a, rows, plan) for plan in plans]
        diffs = [[i for i, (x, y) in enumerate(zip(b, target, strict=True)) if x != y] for b in trials]
        j, = [i for i, d in enumerate(diffs) if not d]
        print('trials', hex(parent), hex(a), j, diffs)
        plan, out = plans[j], trials[j]
        fields = []
        for r in rows:
            i = r['offset']
            d = plan[i]
            field = dict(r, destination=d)
            if r['type'] == 4:
                assert edge(t, a, i-1) == d
                _, b, relas = fs[r['symbol']]
                field.update(object_bytes=len(b), target_bytes=t.fde[d]-d,
                             helper_equal_outside_relocations=d in matches(t, b, relas))
            if r['type'] == 9:
                field['relative'] = t.rel[d]
            print(hex(i), r['type'], hex(d), field.get('object_bytes'), field.get('target_bytes'),
                  field.get('helper_equal_outside_relocations'))
            fields.append(field)
        assert out == target
        for i in range(N):
            assert not census.byte_progress.compare(CF['flip'](out, i), target, [])['relocation_qualified']
        for bad in (out[:-1], out+b'\0'):
            try:
                census.byte_progress.compare(bad, target, [])
            except ValueError as exc:
                assert 'extent' in str(exc)
            else:
                raise AssertionError('extent')
        records.append(dict(start=a, end=a+N, caller=parent, before=before,
                            offset=len(blob), fields=fields, raw_sha256=digest(raw),
                            placed_sha256=digest(out), selected=j, differences=diffs))
        blob.extend(out)
    assert blob[:N] != blob[N:]
    first, second = [plans[r['selected']] for r in records]
    assert {i for i in first if first[i] != second[i]} == {0x29a}
    for _, fields in bodies:
        core, = [r['symbol'] for r in fields if r['offset'] == 0x29a]
        _, helper, relas = fs[core]
        assert all(plan[0x29a] in matches(t, helper, relas) for plan in plans)
    return raw, bytes(blob), dict(target_sha256=census.SHA, records=records,
                                  symbols={n: b[1] for n, b in zip(names, bodies)}, plans=plans)


def main():
    assert __debug__
    print('RE-006 #3915', census.SHA)
    t, ct = census.Target(), CF['Target']()
    plans = assignments(t)
    raw, blob, doc = compare(t, ct, objects('a'), plans)
    assert (raw, blob, doc) == compare(t, ct, objects('b'), plans)
    windows = []
    for r in doc['records']:
        a = r['start']
        windows.append(dict(id=PREFIX+f'{a:x}', label=f'BookOrder pretty JSON ({a:#x})',
            component='orderbook', target='node115', start=a, end=a+N,
            target_body_sha256=digest(t.read(a, N)), source_kind='first-party clean-room rebuild',
            boundary_basis='Complete #115 FDE, Entry call and matching Rust STT_FUNC with CFI',
            source=dict(path=PACKET+'/bodies.bin', encoding='binary', offset=r['offset'],
                        body_sha256=r['placed_sha256']), evidence=PACKET+'/README.md', relocations=None))
    fields = [f for r in doc['records'] for f in r['fields']]
    print('equal', sum(r['before']['raw_equal_bytes'] for r in doc['records']), len(blob), digest(blob))
    print('RELA', sorted(Counter(f['type'] for f in fields).items()))
    print('helpers', Counter(f['helper_equal_outside_relocations'] for f in fields if f['type'] == 4))
    print('controls', len(blob), 'bit flips, 4 lengths, 14 incorrect assignments, 2 distinct bodies')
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
