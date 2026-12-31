"""Link 16 Book field writers using their parent Books and the map reader graph."""
from hashlib import sha256
import json
import runpy
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
sys.path.insert(0, str(ITEMS/'RE-001-node115-foundation-json-time'))
from replay import census
sys.path.insert(0, str(ITEMS/'RE-006-book-user-state-194c500'))
from paths import SPOT, PERP

MD = Cs(CS_ARCH_X86, CS_MODE_64)


def digest(data):
    return sha256(data).hexdigest()


def rel(t, p):
    return p + 4 + struct.unpack('<i', t.read(p, 4))[0]


def op(t, a, i):
    assert a + i < t.fde[a]
    return next(MD.disasm(t.read(a+i, min(15, t.fde[a]-a-i)), a+i))


def edge(t, a, i, mnemonic='call'):
    ins = op(t, a, i)
    assert ins.mnemonic == mnemonic and ins.size == 5
    d = rel(t, a+i+1)
    assert ins.op_str == hex(d) and d in t.fde
    return d


def literal(t, a, i, text):
    ins = op(t, a, i)
    assert ins.mnemonic == 'lea' and 'rip' in ins.op_str and ins.size == 7
    d = rel(t, a+i+3)
    assert t.read(d, len(text)) == text
    print(hex(a), hex(i), hex(d), text.decode())


sys.path.insert(0, str(ITEMS/'RE-010-i3919-exchange-decoder-links'))
from extract import BASE
PRIOR = ITEMS/'RE-006-node115-orderbook-fde-wave3'
KEYS = (b'halfs', b'oid_to_key', b'cloid_tracker', b'bod', b'asset',
        b'user_states', b'last_trade_px', b'total_sz')


def recover(run, records):
    root = Path('work/i89/wave-'+run)/'release/deps'
    builds = {}
    for path in sorted(root.glob('orderbook_rmp_wave3-*.orderbook_rmp_wave3.*.rcgu.o')):
        for name, (_, _, body, fields) in BASE.functions(str(path)).items():
            if '15serialize_field' not in name:
                continue
            possible = [r for r in records if r['length'] == len(body) and
                        r['source_body_sha256'] == digest(body)]
            if not possible:
                continue
            obj = BASE.parse(str(path))
            refs = []
            for at, k, idx, add in fields:
                sym, _, sh, value, _ = obj['symbols'][idx]
                ref = sym or obj['names'][sh]
                if k == 2:
                    ref, = [key.decode() for key in KEYS[5:] if obj['data'][sh][value:].startswith(key)]
                assert k in (2, 4) and add == -4
                refs.append(dict(offset=at, kind=k, addend=add, symbol=ref))
            for row in possible:
                if row['expected_rodata_strings'] and row['expected_rodata_strings'] != [refs[0]['symbol']]:
                    continue
                assert row['start'] not in builds
                assert [(f['offset'], f['kind'], f['addend']) for f in refs] == [
                    (f['offset'], f['kind'], f['addend']) for f in row['relocations']]
                builds[row['start']] = (name, body, refs)
    assert len(builds) == 16
    return builds


def path(t, a, *offsets):
    for i in offsets:
        a = edge(t, a, i)
    return a


def lookup(t, length, offset, child):
    a, = [a for a in t.bylen[length] if t.read(a+offset, 1) == b'\xe8'
          and rel(t, a+offset+1) == child]
    assert edge(t, a, offset) == child
    return a


def maps(t, reader):
    peer = path(t, reader, 0x2f9, 0x135, 0x257)
    assert t.fde[peer] == peer + 509
    shared = edge(t, peer, 0xfe)
    collect = lookup(t, 346, 0xa7, shared)
    convert = lookup(t, 368, 0xe2, collect)
    pair = lookup(t, 636, 0xe9, convert)
    owned = lookup(t, 831, 0x17b, pair)
    borrowed = lookup(t, 1581, 0x395, convert)
    assert edge(t, owned, 0x215) == edge(t, borrowed, 0x263) == pair
    print('map', *map(hex, (reader, peer, shared, collect, convert, pair, owned, borrowed)))
    return owned, borrowed


def labels(t, asset):
    table, = [p-64 for p, value in t.rel.items() if value == asset and
              all(p-64+16*i in t.rel and t.read(t.rel[p-64+16*i], len(s)) == s and
                  t.read(p-56+16*i, 8) == struct.pack('<Q', len(s)) for i, s in enumerate(KEYS))]
    print('table', hex(table), *[hex(t.rel[table+16*i]) for i in range(8)])
    return [t.rel[table+16*i] for i in (5, 6, 7)]


def predict(t):
    plans = {}
    for group, root in enumerate((0x2c6bee0, 0x3c13960)):
        for spot in (False, True):
            if spot:
                reader = (0x194c500, 0x31a8300)[group]
                assert reader in SPOT
                literal(t, root, (0x102, 0x1062)[group], b'spot_books')
                books = edge(t, root, (0x139, 0x109b)[group])
            else:
                reader = (0x1a31200, 0x3157750)[group]
                assert reader in PERP
                literal(t, root, (0xb5, 0x100f)[group], b'perp_dexs')
                books = path(t, root, (0xec, 0x1048)[group], 0xec, 0xb4)
            owned, borrowed = edge(t, books, 0x25b), edge(t, books, 0xef)
            omap, bmap = maps(t, reader)
            literal(t, borrowed, (0x18d, 0x181)[group], b'asset')
            names = labels(t, rel(t, borrowed+(0x190, 0x184)[group]))
            string = edge(t, borrowed, 0x87)
            reserve = edge(t, owned, (0x2e8, 0x2dc)[group])
            number = edge(t, owned, (0x210, 0x204)[group])
            scalar = edge(t, borrowed, (0x1b8, 0x1ac)[group])
            opaths = (0x230, 0x248, 0x260) if not group else (0x224, 0x23c, 0x254)
            bpaths = (0x1d8, 0x1f4, 0x20c) if not group else (0x1cc, 0x1e8, 0x200)
            print('books', *map(hex, (root, books, owned, borrowed, reserve, number, string, scalar)))
            for j, key in enumerate(KEYS[5:]):
                a, b = edge(t, owned, opaths[j]), edge(t, borrowed, bpaths[j])
                method = 'collect_map' if not j else 'write_uint'
                assignments = [(a, (omap if not j else number, reserve, reserve),
                                (method, 'reserve', 'reserve')),
                               (b, (names[j], string, bmap if not j else scalar),
                                (key.decode(), 'write_str', method))]
                for start, plan, symbols in assignments:
                    if start in plans:
                        assert j and plans[start] == (plan, symbols)
                    plans[start] = (plan, symbols)
    return plans


def main():
    t = census.Target()
    print(census.SHA)
    previous = json.loads((HERE/'previous.json').read_bytes())
    plans = predict(t)
    assert len(plans) == 16 and set(plans) == {w['start'] for w in previous}
    prior = json.loads((PRIOR/'records.json').read_bytes())['records']
    rows = [row for row in prior if row['start'] in plans]
    builds = recover('one', rows)
    assert builds == recover('two', rows)
    records, blob = [], bytearray()
    for w in previous:
        a, end = w['start'], w['end']
        assert t.fde[a] == end
        target = t.read(a, end-a)
        symbol, raw, fields = builds[a]
        assert digest(raw) == w['source']['body_sha256']
        assert digest(target) == w['target_body_sha256']
        before = census.byte_progress.compare(raw, target, fields)
        assert before['relocation_qualified']
        plan, names = plans[a]
        out = bytearray(raw)
        for r, d, name in zip(fields, plan, names, strict=True):
            assert name in r['symbol']
            i = r['offset']
            assert out[i:i+4] == bytes(4)
            struct.pack_into('<i', out, i, d + r['addend'] - a - i)
        assert out == target
        for i in range(len(out)):
            bad = out.copy()
            bad[i] ^= 1
            assert bad != target
        for wrong in (out[:-1], out+b'\0'):
            try:
                census.byte_progress.compare(wrong, target, [])
            except ValueError as e:
                assert 'extent' in str(e)
            else:
                raise AssertionError('bad extent accepted')
        assert all(out != t.read(x, len(out)) for x in plans if x != a and t.fde[x] == x+len(out))
        print(hex(a), hex(end), *map(hex, plan), before['raw_equal_bytes'], len(out))
        records.append(dict(start=a, end=end, source_offset=len(blob), source_body_sha256=digest(out),
                            symbol=symbol, fields=fields, destinations=plan, raw=before['raw_equal_bytes'],
                            placed=len(out), relocations=[]))
        blob.extend(out)
    print('bytes', sum(r['raw'] for r in records), len(blob), 'rejected', len(blob), 'bit flips and 32 lengths')
    doc = dict(target_sha256=census.SHA, records=records)
    for name, data in [('placed.bin', blob), ('comparison.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(data)
        assert (HERE/name).read_bytes() == data
    if '--register' in sys.argv:
        register = runpy.run_path(str(ITEMS/'RE-010-i3919-exchange-decoder-links/rebuild.py'))['update_registry']
        register.__globals__['REL'] = str(ITEMS/HERE.name)
        done, skipped = register(previous, records)
        assert len(done) == 16 and not skipped


if __name__ == '__main__':
    main()
