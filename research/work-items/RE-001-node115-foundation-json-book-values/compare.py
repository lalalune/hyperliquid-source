"""RE-001 #3906. Check the value path between JSON book maps and conversion."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census
from fde_extents import eh_frame_records

# Market, JSON visitor, MessagePack visitor, collector, sequence, reader, converter.
PLAN = {
    0x3f48840: ('SpotMarket', 0x3743370, 0x372a070, 0x3cc39c0, 0x3f5da90, 0x403fd60, 0x3877250),
    0x3f48940: ('PerpMarket', 0x3763f50, 0x3734590, 0x3cb2d50, 0x3f75850, 0x4018390, 0x3877390),
}


def digest(b):
    return sha256(b).hexdigest()


def replay_prior(t):
    root = Path('research/byte-windows')
    pins = json.loads(root.with_suffix('.json').read_bytes())['evidence_sha256']
    needed = {0x3ef1a90} | {r[i] for r in PLAN.values() for i in (1, 5, 6)}

    def read(path):
        data = Path(path).read_bytes()
        assert digest(data) == pins[path]
        return data

    for shard in ('p06-l1map-readers', 'fp-orderbook', 'vendored-crates-p16', 'dep-vendored-crates-05'):
        for w in json.loads((root / (shard + '.json')).read_bytes())['windows']:
            a = w['start']
            if a not in needed:
                continue
            needed.remove(a)
            s = w['source']
            s.setdefault('length', w['end'] - a)
            assert t.fde[a] == w['end'] == a + s['length']
            target = t.read(a, s['length'])
            src = read(s['path'])[s['offset']:s['offset']+s['length']]
            assert digest(src) == s['body_sha256'] and digest(target) == w['target_body_sha256']
            rel = w['relocations']
            if rel:
                fields = json.loads(read(rel['path']))
                for key in rel['pointer']:
                    fields = fields[key]
                assert census.byte_progress.compare(src, target, fields)['relocation_qualified']
            else:
                assert src == target
            print('prior', hex(a), digest(src), digest(target))
    assert not needed


def cfi(t, frame, obj, fn):
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    pos, = [x for x, (k, s, add) in obj.relocs[i].items()
            if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = pos - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start+4)[0]
    assert frame['lsda'] is None
    for offset, va, skip in [(cie, frame['cie'], range(0)), (start, frame['fde'], range(4, 12))]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        src = raw[offset:offset+size]
        dst = t.read(va, size)
        assert _strict_all(i in skip or x == y for i, (x, y) in enumerate(zip(src, dst, strict=True)))
        print('unwind', hex(va), src.hex(), dst.hex())


def call(t, start, offset, dest):
    pc = start + offset
    assert pc+5 <= t.fde[start] and dest in t.fde
    assert t.read(pc, 5) == b'\xe8' + struct.pack('<i', dest-pc-5)
    print(hex(start), hex(pc), t.read(pc, 5).hex(), hex(dest))


def compare(t, frames, dirs):
    replay_prior(t)
    functions = []
    for unit in ('00', '10', '13'):
        pattern = 'x86_64-unknown-linux-gnu/release/deps/row_reads-*.row_reads.*-cgu.' + unit + '.rcgu.o'
        (p,), (q,) = (list(d.glob(pattern)) for d in dirs)
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print('equal unit', unit, digest(p.read_bytes()))
        obj = census.Obj(p)
        functions.extend((obj, f) for f in obj.funcs)
    rows, pool = [], b''
    for a, (market, parent, rmp, collector, seq, reader, convert) in PLAN.items():
        def select(term):
            found, = [(o, f) for o, f in functions if term in f[0] and market in f[0]
                      and 'CurrentState' in f[0] and 'StrRead' in f[0]]
            return found

        obj, fn = select('next_value_seed')
        symbol, body, fields, _, _ = fn
        code = t.read(a, t.fde[a]-a)
        assert len(code) == len(body) == 250
        assert not census.operand_check(t, obj, fn, a)[1]
        cfi(t, frames[a], obj, fn)
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        stats = census.byte_progress.compare(body, code, rels)
        assert stats['relocation_qualified']
        dests = [0x3ef1a90, reader, convert, 0x647dd08, 0x64df520]

        def bound(data, base=a):
            return [base+x+4+struct.unpack_from('<i', data, x)[0] for x, *_ in fields]

        assert bound(code) == dests
        assert [(x, k) for x, k, _, _ in fields] == [(110, 4), (151, 4), (207, 4), (240, 2), (246, 9)]
        assert _strict_all(add == -4 and body[x:x+4] == bytes(4) for x, _, _, add in fields)
        for (x, _, sym, _), dest, tag, size in zip(fields[:3], dests[:3],
                ['peek_error', 'WireState', 'convert'], [207, 7260, 736], strict=True):
            call(t, a, x-1, dest)
            assert tag in sym.name and (tag == 'peek_error' or market in sym.name)
            child, = [f for _, f in functions if f[0] == sym.name]
            assert len(child[1]) == size
            print(tag, size, t.fde[dest]-dest, digest(child[1]))
        assert 'panic_const_add_overflow' in fields[-1][2].name
        assert t.rel[dests[-1]] == 0x1681da0 in t.fde
        loc, off, _ = obj.referent(fields[3][2], 0)
        ptr, n, line, col = struct.unpack('<QQII', obj.bytes(loc))
        assert (off, ptr, line, col) == (0, 0, 597, 9)
        kind, path, add = obj.relocs[loc][0]
        assert (kind, add) == (1, 0)
        idx, pos, _ = obj.referent(path, 0)
        assert obj.bytes(idx)[pos:pos+n].endswith(b'/src/read.rs')
        assert struct.unpack('<QQII', t.read(dests[3], 24)) == (0, 60, 570, 9)
        assert t.read(t.rel[dests[3]], 60).endswith(b'/serde_json/src/read.rs')
        print('read.rs', (n, line, col), (60, 570, 9))
        call(t, parent, 0x12d, a)
        call(t, parent, 0x252, collector)
        call(t, rmp, 0x1e0, convert)
        call(t, rmp, 0x3c4, collector)
        call(t, seq, 0x2fe, reader)
        call(t, seq, 0x31b, convert)
        _, visitor = select('visit_map')
        assert any(x == 0x12e and s.name == symbol for x, _, s, _ in visitor[2])
        _, pair = select('next_element_seed')
        for outer, dest in [(visitor, parent), (pair, seq)]:
            n = t.fde[dest]-dest
            print('control', hex(dest), len(outer[1]), n, digest(outer[1]))
            if n == len(outer[1]):
                diff = census.byte_progress.compare(outer[1], t.read(dest, n), census.rows_for(outer))
                assert not diff['relocation_qualified']
                print('visitor differences', diff['non_relocation_difference_offsets'])
        assert [s.name for _, _, s, _ in pair[2][6:8]] == [s.name for _, _, s, _ in fields[1:3]]
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            assert not (bound(bad) == dests and
                        census.byte_progress.compare(body, bad, rels)['relocation_qualified'])
        assert not census.byte_progress.compare(body, t.read(a+1, len(body)), rels)['relocation_qualified']
        other, = set(PLAN) - {a}
        wrong = t.read(other, len(body))
        assert census.byte_progress.compare(body, wrong, rels)['relocation_qualified']
        assert [i for i, (x, y) in enumerate(zip(bound(wrong, other), dests, strict=True)) if x != y] == [1, 2]
        print(hex(a), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=census.demangle([symbol])[0], mangled=symbol, offset=len(pool),
                         relocations=rels, names=[s.name for _, _, s, _ in fields], caller=parent,
                         site=parent+0x12d, bindings=dests, body_sha256=digest(body),
                         target_body_sha256=digest(code), **stats))
        assert not pool or pool == body
        pool += body
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 2
    t = census.Target()
    print('node115', digest(t.raw))
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r["start"] in PLAN}
    pool, rows = compare(t, frames, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, shift, twin swap and every single-byte mutation')
