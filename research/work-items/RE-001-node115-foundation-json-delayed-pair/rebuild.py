"""RE-001 #3906. Compare the delayed tuple, its Result and the competing vector cleanup."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, data, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

SEQ, MAP, SEED = 0x376c220, 0x3743b70, 0x3f650e0
VECTOR, VDROP, RESULT, PAIR = 0x3fbe210, 0x3da74f0, 0x3f2b810, 0x36cd9e0
ACTION, IO, VT = 0x3d8e910, 0x3f38b20, 0x647cd30
RESUME, FREE, CLEAN = 0x63f0a50, 0x64df4a0, 0x64df4c0
EDGES = {
    SEED: [0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x3fd2100, 0x3f4cb30, 0x3ef3560,
           VECTOR, FREE, VDROP, FREE, VT, 0x45a8f80, IO, FREE, 0x4671240, VT,
           VT, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00, 0x64df848, 0x647de00,
           0x64df520, FREE, RESUME, RESULT, FREE, RESUME, RESULT, RESUME, CLEAN],
    RESULT: [FREE, ACTION, IO, FREE, ACTION, FREE, RESUME, CLEAN],
    PAIR: [ACTION, FREE, ACTION, FREE, RESUME, CLEAN],
}


def pick(objects, *parts):
    (one,) = [(o, f) for o in objects for f in o.funcs
              if 'DelayedAction' in f[0] and all(p in f[0] for p in parts)]
    return one


def action_symbol(objects):
    symbol, = [f[0] for o in objects for f in o.funcs
               if '6Action' in f[0] and 'Drop4drop' in f[0]]
    return symbol


def link(objects, obj, f, offset):
    sym, = [s for x, k, s, add in f[2] if (x, k, add) == (offset, 4, -4)]
    name = reference(obj, sym)
    hit, = [(o, g) for o in objects for g in o.funcs if g[0] == name]
    return hit


def check(t, frames, objects, a, obj, fn):
    name, body, fields, _, _ = fn
    code = t.read(a, t.fde[a]-a)
    if not (len(body) == len(code) and bindings(a, code, fields) == EDGES[a]):
        raise AssertionError()
    if not (not census.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    table = unwind(t, frames[a], obj, fn)
    rels = census.rows_for(fn)
    for rel in rels:
        del rel['symbol']
    stats = census.byte_progress.compare(body, code, rels)
    if not (stats['relocation_qualified']):
        raise AssertionError()
    names = []
    for (x, kind, sym, add), dest in zip(fields, EDGES[a], strict=True):
        label = reference(obj, sym)
        names.append(label)
        if not (add == -4 and body[x:x+4] == bytes(4)):
            raise AssertionError()
        if kind == 9:
            va, role = GOT[dest]
            if not (t.rel[dest] == va in t.fde and role in label):
                raise AssertionError()
        elif kind == 2:
            data(t, objects, obj, sym, dest, VT)
        else:
            if not (kind == 4):
                raise AssertionError()
            if dest == RESUME:
                if not (label == '_Unwind_Resume'):
                    raise AssertionError()
            else:
                match = helper(t, objects, obj, sym, dest)
                if dest == ACTION:
                    if not (label == action_symbol(objects)):
                        raise AssertionError()
                if dest in (VECTOR, VDROP):
                    owner, child, targets = match
                    if not (targets.count(ACTION) == 2):
                        raise AssertionError()
                    if dest == VDROP:
                        if not (targets == [ACTION, ACTION, RESUME, CLEAN]):
                            raise AssertionError()
                    for (_, _, s, _), target in zip(child[2], targets, strict=True):
                        if target == ACTION:
                            if not (reference(owner, s) == action_symbol(objects)):
                                raise AssertionError()
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(a, bad, fields) != EDGES[a]):
            raise AssertionError()
    for bad in (t.read(a+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
    print(hex(a), digest(body), stats['raw_equal_bytes'], len(body), len(fields), table)
    return dict(**frames[a], symbol=census.demangle([name])[0], mangled=name,
                relocations=rels, names=names, exception_table=table, bindings=EDGES[a],
                body_sha256=digest(body), target_body_sha256=digest(code), **stats)


def compare(t, dirs):
    objects, other = load(dirs, 'vector.vector.*.rcgu.o')
    frames = {r['start']: r for r in eh_frame_records(t.raw)[1] if r['start'] in EDGES}
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    call(t, 0x3c978f0, 0xf1, SEQ)
    call(t, 0x3c978f0, 0x232, MAP)
    call(t, SEQ, 0x9e, SEED)
    call(t, MAP, 0x14a, VECTOR)
    for parent, cleanup, collector in [(SEQ, 0x1e8, 0x161), (MAP, 0x2f5, 0x23b)]:
        call(t, parent, cleanup, PAIR)
        call(t, parent, collector, 0x3cbed70)
    for offset in (0x3a1, 0x3d4):
        call(t, SEED, offset, RESULT)

    obj, seed = pick(objects, 'next_element_seed', '4Time')
    owner, result = link(objects, obj, seed, 0x3a2)
    if not ('6Result' in result[0] and '4Time' in result[0]):
        raise AssertionError()
    if not (link(objects, obj, seed, 0x3d5)[1][0] == result[0]):
        raise AssertionError()
    _, vec = link(objects, obj, seed, 0x1fe)
    if not ('VecVisitor' in vec[0] and 'deserialize_seq' in vec[0]):
        raise AssertionError()

    # The second model fits both callers but the reader alone cannot distinguish it.
    alt, twin = pick(other, 'next_element_seed', '4Time')
    if not (twin[1] == seed[1]):
        raise AssertionError()
    if not (bindings(SEED, t.read(SEED, 999), twin[2]) == EDGES[SEED]):
        raise AssertionError()
    for site, expected in [(0x1fe, 727), (0x2a1, 133), (0x3a2, 268)]:
        _, miss = link(other, alt, twin, site)
        if not (len(miss[1]) == expected):
            raise AssertionError()
        print('external model', hex(site), expected, digest(miss[1]))
    for va, tag, x, size in [(SEQ, 'visit_seq', 0x1e9, 526), (MAP, 'visit_map', 0x2f6, 799)]:
        if not (t.fde[va]-va == size):
            raise AssertionError()
        o, caller = pick(other, '4Rows', tag, '4Time')
        if not (len(caller[1]) == size):
            raise AssertionError()
        if va == SEQ:
            if not (link(other, o, caller, 0x9f)[1][0] == twin[0]):
                raise AssertionError()
        stats = census.byte_progress.compare(caller[1], t.read(va, size), census.rows_for(caller))
        if not (stats['relocation_qualified']):
            raise AssertionError()
        _, miss = link(other, o, caller, x)
        if not (len(miss[1]) == 209):
            raise AssertionError()
        o, local = pick(objects, '4Rows', tag, '4Time')
        if not (len(local[1]) == size-1):
            raise AssertionError()
        _, cleanup = link(objects, o, local, x-1)
        if not (len(cleanup[1]) == 165):
            raise AssertionError()
        if va == SEQ:
            if not (link(objects, o, local, 0x9f)[1][0] == seed[0]):
                raise AssertionError()
        else:
            if not (link(objects, o, local, 0x14b)[1][0] == vec[0]):
                raise AssertionError()
        print(tag, stats['raw_equal_bytes'], size, 'local', len(local[1]),
              'pair drops', len(miss[1]), len(cleanup[1]))

    # The plain vector Result is the same size with the same linked roles.
    plain, = [f for o in objects for f in o.funcs if 'DelayedAction' in f[0]
              and '6Result' in f[0] and len(f[1]) == 254 and '4Time' not in f[0]]
    wrong = census.byte_progress.compare(plain[1], t.read(RESULT, 254), census.rows_for(plain))
    if not (not wrong['relocation_qualified']):
        raise AssertionError()
    print('plain vector control', digest(plain[1]), wrong['non_relocation_difference_offsets'])

    # Two other CGUs contain the right pair cleanup. Neither is the caller's local callee.
    copies = [(o, f) for o in objects for f in o.funcs if 'DelayedAction' in f[0]
              and '4Time' in f[0] and 'drop_in_place' in f[0] and len(f[1]) == 195]
    if not (len(copies) == 2 and copies[0][1][1] == copies[1][1][1]):
        raise AssertionError()
    for o, f in copies:
        check(t, frames, objects, PAIR, o, f)
        for a in (0x3d54010, 0x452bd10, 0x484ea90, 0x57d6cd0, 0x5945590):
            if not (t.fde[a]-a == 195):
                raise AssertionError()
            code = t.read(a, 195)
            if not (census.byte_progress.compare(f[1], code, census.rows_for(f))['relocation_qualified']):
                raise AssertionError()
            dests = bindings(a, code, f[2])
            expected = ACTION if a in (0x3d54010, 0x452bd10) else 0x5b1d0f0
            if not (dests == [expected, FREE, expected, FREE, RESUME, CLEAN]):
                raise AssertionError()
            print('pair control', hex(a), hex(expected))

    rows, pool = [], b''
    for a, o, f, parent, off, dep in [(RESULT, owner, result, SEED, 0x3a1, 'rust-core'),
                                     (SEED, obj, seed, SEQ, 0x9e, 'vendored-crates')]:
        row = check(t, frames, objects, a, o, f)
        row.update(component='foundation', dependency=dep, offset=len(pool),
                   caller=parent, site=parent+off)
        rows.append(row)
        pool += f[1]
    if not (rows[1]['names'][12] == rows[0]['names'][2]):
        raise AssertionError()
    return pool, rows


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    body, rows = compare(t, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(body),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if not ((HERE / name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()
