"""RE-005 #3929. Follow both map readers into the same four-word specialization."""
import argparse
import json
from pathlib import Path
import struct
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
WI = Path.cwd()/'research/work-items'
PREFIX = 'RE-005-node115-serialization-'
sys.path.insert(0, str(WI/(PREFIX+'vector-unwind')))
import unwind
from unwind import BASE, ROOT, h, qc, sha, check, three, compile_support, proof, wide
sys.path.insert(0, str(WI/(PREFIX+'greeting-row-chain')))
from upper import ARCHIVE, LIMBS, WORD, SIG, LOCS, va

ROOTS = [(0x4de6470, '5Votes', 'records.json'), (0x4de6040, '6Proofs', 'proof.json')]
TARGET = dict(path=h.TARGET, sha256=h.SHA)


def source(src, mode):
    path = next((Path.home()/'.cargo/registry/cache').glob('*/bincode-2.0.1.crate'))
    check(sha(path.read_bytes()) == ARCHIVE, 'bincode archive')
    with tarfile.open(path, 'r:gz') as tar:
        unit = tar.extractfile('bincode-2.0.1/src/de/impl_core.rs').read().decode()
    unit = unit[unit.index('use core::mem'):]
    body = (HERE/'words.rs').read_text()
    if mode == 'module':
        unit = 'mod collect {\n'+unit+'\n}\nuse collect::collect_into_array;'
    if mode == 'first':
        body = body.replace('let Some(_) = d.config.limit()', 'd.config.limit().is_some()')
    refund = """            if d.config.limit().is_some() {
                d.bytes_read -= stride;
            }"""
    check(src.count(refund) == 1, 'vector refund')
    src = src.replace(refund, '            d.unclaim_bytes_read(stride);')
    return src[:src.index('impl Decode for [u64; 4]')]+body+src[src.index('impl<A: Decode, B: Decode'):]+unit


def location(t, slots, objs, o, ref, dst):
    addr, part, line, col = LOCS[dst]
    path = f'z_forks/bincode-fork/src/de/{part}.rs'.encode()
    check(slots[dst] == addr and va(t, addr, len(path)) == path and
          va(t, dst+8, 16) == struct.pack('<QII', len(path), line, col), 'target Location')
    sec = o.syms[ref][2]
    (pos, kind, add, sym), = o.rel[sec]
    ptr, n, ln, column = struct.unpack('<QQII', o.section(sec))
    filename = three['symbol'](objs, o, sym)[3][:n]
    check((pos, kind, add, ptr, filename) == (0, 1, 0, 0, b'fork/de.rs'), 'source Location')
    return dict(target=[path.decode(), line, col], source=[filename.decode(), ln, column])


def reference(path):
    rec = json.loads(path.read_text())
    check(rec['target'] == TARGET, 'reference digest')
    return {int(r['start'], 16): r for r in rec['rows']}


def trace(t, slots, objs, which, mode):
    root, tag, file = ROOTS[which]
    old = reference(BASE/file)
    old[LIMBS] = reference(WI/(PREFIX+'greeting-row-chain')/'upper.json')[LIMBS]
    entry, = [s for o, i, s in objs if tag in s and '6Decode6decode' in s]
    todo, seen, rows = [(root, entry)], set(), {}
    while todo:
        a, name = todo.pop()
        if (a, name) in seen:
            continue
        seen.add((a, name))
        o, i = qc.get(objs, name)
        b = o.section(i)
        f = t.fdes[a]
        check(t.table[a] == f['fde'], 'FDE index')
        z = t.body(a, f['range'])
        fields = list(h.bundle['relocations'](o, i))
        prior = old[a]
        check(sha(z) == prior['target_sha256'], 'node '+hex(a))
        if a == LIMBS and mode != 'joint':
            good = (WI/(PREFIX+'greeting-row-chain')/'upper.bin').read_bytes()[:len(z)]
            check(sha(good) == prior['sha256'], 'baseline')
            bad = [j for j, (x, y) in enumerate(zip(b, good)) if x != y] if len(b) == len(z) else None
            check((len(b), bad) == ((144, None) if mode == 'module' else (479, [20, 22, 23])), 'control')
            three['require_failure'](lambda: three['check_body'](a, b, z, prior['relocations']))
            return dict(mode=mode, symbol=name, size=len(b), mismatch=bad, raw=b.hex(), fields=fields)
        check(len(b) == len(z) and sha(b) == prior['sha256'], 'compiler body '+hex(a))
        ins = h.decode(z)
        for r, (_, _, _, ref), before in zip(fields, o.rel.get(i, []), prior['relocations'], strict=True):
            check(all(v == before[k] for k, v in r.items() if k != 'symbol'), 'RELA')
            dst = int(before['destination'], 16)
            sym = r['symbol']
            r['destination'] = hex(dst)
            if 'resolved' in before:
                check(slots[dst] == int(before['resolved'], 16), 'GOT')
                dst = slots[dst]
                r['resolved'] = hex(dst)
            if dst in old:
                todo.append((dst, sym.removeprefix('.text.')))
            elif r['type'] == 2:
                if dst in LOCS:
                    r['data'] = location(t, slots, objs, o, ref, dst)
                else:
                    r['data'] = wide.data_ref(t, slots, objs, o, i, ref, dst, a, ins)
                    check(r['data'] == before['data'], 'literal')
            else:
                check(sym == before['symbol'], 'external '+sym)
        frame = h.frame['extract_frame'](o, i)
        row = dict(start=hex(a), size=len(b), fde=hex(f['fde']), sha256=sha(b), target_sha256=sha(z),
                   **frame, **three['check_body'](a, b, z, fields))
        if a in rows:
            other = rows[a]
            check(other['sha256'] == sha(b) and h.frame['linked_program'](other) ==
                  h.frame['linked_program'](row) and other['lsda'] == row['lsda'], 'shared body')
        else:
            rows[a] = dict(row, symbols={})
        rows[a]['symbols'][name] = fields
    check(rows.keys() == old.keys(), 'reachable set')
    return rows


def fields(row):
    return next(iter(row['symbols'].values()))


def validate(t, rows, which):
    vec = (0x5825e60, 0x5826110)[which]
    caller = (SIG, 0x542bfd0)[which]
    limbs = fields(rows[LIMBS])
    calls = [r for r in fields(rows[caller]) if r['destination'] == hex(LIMBS)]
    check([r['offset'] for r in calls] == ([25, 93], [86, 212])[which], 'two groups')
    check(len(rows[LIMBS]['symbols']) == 1 and all(r['type'] == 4 for r in calls), 'one reader')
    check([r['offset'] for r in limbs if r['destination'] == hex(WORD)] == [95, 162, 229, 292],
          'four scalar reads')
    check(len(rows[WORD]['symbols']) == 1, 'one scalar for vector and words')
    vector = fields(rows[vec])
    check(vector[0]['destination'] == hex(WORD) and vector[0]['symbol'] == limbs[0]['symbol'], 'scalar')
    refund, = [r for r in vector if r['destination'] == '0x64b0ff0']
    check(refund['symbol'] == limbs[6]['symbol'] and refund['data'] == limbs[6]['data'], 'refund alias')
    rec = dict(target=TARGET, windows=len(rows), rows=list(rows.values()))
    v = rows[vec]
    frame = h.frame['target_record'](t, vec)
    check(v['lsda'] == unwind.MISS and frame['lsda'].hex() == unwind.MATCH and
          frame['program'] == h.frame['linked_program'](v), 'vector frame')
    three['require_failure'](lambda: h.frame['verify_records'](rec, t))
    rest = [r for a, r in rows.items() if a != vec]
    stats = h.frame['verify_records'](dict(rec, windows=len(rest), rows=rest), t)
    return dict(root=hex(ROOTS[which][0]), rows=list(rows.values()), frames=stats,
                mismatch=dict(vector=hex(vec), target_lsda=unwind.MATCH, object_lsda=v['lsda']))


def capture(t, slots, jem):
    builds, misses, bodies = [], [], {}
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        base = Path(tmp)
        pair = base/'paired'
        pair.mkdir()
        src = unwind.prepare(base, pair, jem)
        # This temporary fork now includes bincode's MIT MaybeUninit implementation.
        lib = (base/'fork/lib.rs').read_text().replace('#![forbid(unsafe_code)]', '')
        for mode in ('joint', 'first', 'module'):
            unwind.fork(base, source(src, mode), lib, 0)
            for j in range(2 if mode == 'joint' else 1):
                objs = proof.build(pair, base, jem, 6) if j else compile_support(base, jem, 4)
                rows = trace(t, slots, objs, j, mode)
                if mode != 'joint':
                    misses.append(rows)
                    continue
                builds.append(validate(t, rows, j))
                for r in rows.values():
                    o, i = qc.get(objs, next(iter(r['symbols'])))
                    b = o.section(i)
                    check(bodies.setdefault(r['sha256'], b) == b, 'body collision')
    refs = [BASE/file for _, _, file in ROOTS]+[WI/(PREFIX+'greeting-row-chain')/'upper.json']
    return dict(target=TARGET, archive=ARCHIVE, references={str(p.relative_to(ROOT)): sha(p.read_bytes())
                for p in refs}, builds=builds, negatives=misses, bodies={k: b.hex() for k, b in bodies.items()})


def report(t, rec):
    union = {}
    for build in rec['builds']:
        print(build['root'], len(build['rows']), build['frames'], build['mismatch'])
        for row in build['rows']:
            a = int(row['start'], 16)
            other = union.setdefault(a, row)
            check(all(row[k] == other[k] for k in ('size', 'sha256', 'target_sha256', 'lsda')),
                  'shared FDE')
            check([r['destination'] for r in fields(row)] == [r['destination'] for r in fields(other)],
                  'shared operands')
            if a in (SIG, 0x542bfd0, LIMBS, WORD):
                b = bytes.fromhex(rec['bodies'][row['sha256']])
                rels = fields(row)
                three['controls'](t, dict(row, relocations=rels), b)
                for j, r in enumerate(rels):
                    if r['destination'] in (hex(LIMBS), hex(WORD)):
                        bad = rels.copy()
                        bad[j] = dict(r, destination='0x2cd7d90' if a != LIMBS else '0x2cd7ac0')
                        three['require_failure'](lambda: three['check_body'](a, b, t.body(a, len(b)), bad))
                print(hex(a), len(b), row['raw_equal_bytes'], row['non_relocation_bytes'], len(rels))
    for miss in rec['negatives']:
        print(miss['mode'], miss['size'], miss['mismatch'])
    rows = list(union.values())
    print('distinct FDEs', len(rows), 'body hashes', len(rec['bodies']), 'raw-equal', sum(r['raw_equal'] for r in rows))
    print('size raw fixed fields', *(sum(r[k] for r in rows) for k in
          ('size', 'raw_equal_bytes', 'non_relocation_bytes')), sum(len(fields(r)) for r in rows))
    print('rejected byte edits, truncations, frame mutations and lower call substitutions')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    data = (ROOT/h.TARGET).read_bytes()
    check(sha(data) == h.SHA, 'digest')
    print('Linux x86-64 node #115', h.SHA)
    t = h.frame['Target'](data)
    slots = {a: d for a, k, d in struct.iter_unpack('<QQq', h.bundle['section'](t, '.rela.dyn')) if k == 8}
    jem = qc.allocator(ROOT/'work/serialization-joint-allocator')
    rec = capture(t, slots, jem)
    check(rec == capture(t, slots, jem), 'repeat')
    report(t, rec)
    raw = (json.dumps(rec, indent=1, sort_keys=True)+'\n').encode()
    path = HERE/'records.json'
    if args.write:
        path.write_bytes(raw)
    check(path.read_bytes() == raw, 'record drift')
    print(sha(raw), path.name)


if __name__ == '__main__':
    main()
