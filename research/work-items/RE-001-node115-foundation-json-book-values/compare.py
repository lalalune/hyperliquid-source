"""RE-001 #3906. Check the value path between JSON book maps and conversion."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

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
        if not (digest(data) == pins[path]):
            raise AssertionError()
        return data

    for shard in ('p06-l1map-readers', 'fp-orderbook', 'vendored-crates-p16', 'dep-vendored-crates-05'):
        for w in json.loads((root / (shard + '.json')).read_bytes())['windows']:
            a = w['start']
            if a not in needed:
                continue
            needed.remove(a)
            s = w['source']
            s.setdefault('length', w['end'] - a)
            if not (t.fde[a] == w['end'] == a + s['length']):
                raise AssertionError()
            target = t.read(a, s['length'])
            src = read(s['path'])[s['offset']:s['offset']+s['length']]
            if not (digest(src) == s['body_sha256'] and digest(target) == w['target_body_sha256']):
                raise AssertionError()
            rel = w['relocations']
            if rel:
                fields = json.loads(read(rel['path']))
                for key in rel['pointer']:
                    fields = fields[key]
                if not (census.byte_progress.compare(src, target, fields)['relocation_qualified']):
                    raise AssertionError()
            else:
                if not (src == target):
                    raise AssertionError()
            print('prior', hex(a), digest(src), digest(target))
    if not (not needed):
        raise AssertionError()


def cfi(t, frame, obj, fn):
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    pos, = [x for x, (k, s, add) in obj.relocs[i].items()
            if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = pos - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start+4)[0]
    if not (frame['lsda'] is None):
        raise AssertionError()
    for offset, va, skip in [(cie, frame['cie'], range(0)), (start, frame['fde'], range(4, 12))]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        src = raw[offset:offset+size]
        dst = t.read(va, size)
        if not (all(i in skip or x == y for i, (x, y) in enumerate(zip(src, dst, strict=True)))):
            raise AssertionError()
        print('unwind', hex(va), src.hex(), dst.hex())


def call(t, start, offset, dest):
    pc = start + offset
    if not (pc+5 <= t.fde[start] and dest in t.fde):
        raise AssertionError()
    if not (t.read(pc, 5) == b'\xe8' + struct.pack('<i', dest-pc-5)):
        raise AssertionError()
    print(hex(start), hex(pc), t.read(pc, 5).hex(), hex(dest))


def compare(t, frames, dirs):
    replay_prior(t)
    functions = []
    for unit in ('00', '10', '13'):
        pattern = 'x86_64-unknown-linux-gnu/release/deps/row_reads-*.row_reads.*-cgu.' + unit + '.rcgu.o'
        (p,), (q,) = (list(d.glob(pattern)) for d in dirs)
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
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
        if not (len(code) == len(body) == 250):
            raise AssertionError()
        if not (not census.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        cfi(t, frames[a], obj, fn)
        rels = census.rows_for(fn)
        for r in rels:
            del r['symbol']
        stats = census.byte_progress.compare(body, code, rels)
        if not (stats['relocation_qualified']):
            raise AssertionError()
        dests = [0x3ef1a90, reader, convert, 0x647dd08, 0x64df520]

        def bound(data, base=a):
            return [base+x+4+struct.unpack_from('<i', data, x)[0] for x, *_ in fields]

        if not (bound(code) == dests):
            raise AssertionError()
        if not ([(x, k) for x, k, _, _ in fields] == [(110, 4), (151, 4), (207, 4), (240, 2), (246, 9)]):
            raise AssertionError()
        if not (all(add == -4 and body[x:x+4] == bytes(4) for x, _, _, add in fields)):
            raise AssertionError()
        for (x, _, sym, _), dest, tag, size in zip(fields[:3], dests[:3],
                ['peek_error', 'WireState', 'convert'], [207, 7260, 736], strict=True):
            call(t, a, x-1, dest)
            if not (tag in sym.name and (tag == 'peek_error' or market in sym.name)):
                raise AssertionError()
            child, = [f for _, f in functions if f[0] == sym.name]
            if not (len(child[1]) == size):
                raise AssertionError()
            print(tag, size, t.fde[dest]-dest, digest(child[1]))
        if not ('panic_const_add_overflow' in fields[-1][2].name):
            raise AssertionError()
        if not (t.rel[dests[-1]] == 0x1681da0 in t.fde):
            raise AssertionError()
        loc, off, _ = obj.referent(fields[3][2], 0)
        ptr, n, line, col = struct.unpack('<QQII', obj.bytes(loc))
        if not ((off, ptr, line, col) == (0, 0, 597, 9)):
            raise AssertionError()
        kind, path, add = obj.relocs[loc][0]
        if not ((kind, add) == (1, 0)):
            raise AssertionError()
        idx, pos, _ = obj.referent(path, 0)
        if not (obj.bytes(idx)[pos:pos+n].endswith(b'/src/read.rs')):
            raise AssertionError()
        if not (struct.unpack('<QQII', t.read(dests[3], 24)) == (0, 60, 570, 9)):
            raise AssertionError()
        if not (t.read(t.rel[dests[3]], 60).endswith(b'/serde_json/src/read.rs')):
            raise AssertionError()
        print('read.rs', (n, line, col), (60, 570, 9))
        call(t, parent, 0x12d, a)
        call(t, parent, 0x252, collector)
        call(t, rmp, 0x1e0, convert)
        call(t, rmp, 0x3c4, collector)
        call(t, seq, 0x2fe, reader)
        call(t, seq, 0x31b, convert)
        _, visitor = select('visit_map')
        if not (any(x == 0x12e and s.name == symbol for x, _, s, _ in visitor[2])):
            raise AssertionError()
        _, pair = select('next_element_seed')
        for outer, dest in [(visitor, parent), (pair, seq)]:
            n = t.fde[dest]-dest
            print('control', hex(dest), len(outer[1]), n, digest(outer[1]))
            if n == len(outer[1]):
                diff = census.byte_progress.compare(outer[1], t.read(dest, n), census.rows_for(outer))
                if not (not diff['relocation_qualified']):
                    raise AssertionError()
                print('visitor differences', diff['non_relocation_difference_offsets'])
        if not ([s.name for _, _, s, _ in pair[2][6:8]] == [s.name for _, _, s, _ in fields[1:3]]):
            raise AssertionError()
        for i in range(len(code)):
            bad = bytearray(code)
            bad[i] ^= 1
            if not (not (bound(bad) == dests and
                        census.byte_progress.compare(body, bad, rels)['relocation_qualified'])):
                raise AssertionError()
        if not (not census.byte_progress.compare(body, t.read(a+1, len(body)), rels)['relocation_qualified']):
            raise AssertionError()
        other, = set(PLAN) - {a}
        wrong = t.read(other, len(body))
        if not (census.byte_progress.compare(body, wrong, rels)['relocation_qualified']):
            raise AssertionError()
        if not ([i for i, (x, y) in enumerate(zip(bound(wrong, other), dests, strict=True)) if x != y] == [1, 2]):
            raise AssertionError()
        print(hex(a), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], list(map(hex, dests)))
        rows.append(dict(**frames[a], component='foundation', dependency='vendored-crates',
                         symbol=census.demangle([symbol])[0], mangled=symbol, offset=len(pool),
                         relocations=rels, names=[s.name for _, _, s, _ in fields], caller=parent,
                         site=parent+0x12d, bindings=dests, body_sha256=digest(body),
                         target_body_sha256=digest(code), **stats))
        if not (not pool or pool == body):
            raise AssertionError()
        pool += body
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 2):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r["start"] in PLAN}
    pool, rows = compare(t, frames, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, data in [('bodies.bin', pool), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, digest(data))
    census.HERE = HERE
    census.verify()
    print('verified both builds, CFI, shift, twin swap and every single-byte mutation')
