"""Static checks for the signed vote tuple and nested key attribution."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, data, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

A, PARENT, VALUE, VT = 0x3f6cff0, 0x377c640, 0x404db80, 0x647b8f0
RESUME, FREE = 0x63f0a50, 0x64df4a0
DESTS = [0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x40002b0, 0x3f4cb30, VALUE,
         VT, 0x45a8f80, 0x3ef3560, FREE, 0x3930730, 0x458cd30, FREE,
         0x3f38b20, FREE, 0x4671240, VT, VT, 0x3ef2ab0, 0x647dd08,
         0x64df520, 0x647de00, 0x64df848, 0x647de00, 0x64df520, FREE, RESUME,
         FREE, RESUME, 0x3f375c0, 0x3f375c0, RESUME, 0x64df4c0]
MISSES = {VALUE: (3434, 3860, 'UniqueKeyState'),
          0x3930730: (201, 96, 'BTreeMap'),
          0x3f375c0: (193, 294, '6Result')}


def pick(objects, *tags):
    only, = [(obj, f) for obj in objects for f in obj.funcs
             if 'UniqueKeyState' in f[0] and all(tag in f[0] for tag in tags)]
    return only


def compare(t, dirs):
    objects, negative = load(dirs, 'vector.vector.*.rcgu.o')
    code = t.read(A, t.fde[A]-A)
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    if not (len(code) == 1200):
        raise AssertionError()
    call(t, PARENT, 0xd1, A)
    call(t, PARENT, 0x20a, 0x3cba470)
    call(t, A, 0x130, 0x40002b0)
    call(t, A, 0x190, VALUE)
    for off in (0x295, 0x436):
        call(t, VALUE, off, 0x3ca9720)
    call(t, 0x3ca9720, 0x232, 0x3735bf0)
    call(t, 0x3735bf0, 0xd1, 0x3f47b60)
    call(t, 0x3735bf0, 0xf5, 0x3f49340)
    call(t, 0x3f49340, 0x97, 0x4035850)
    if not (t.read(0x3f47b60+0x9d, 3) == bytes.fromhex('488d15')):
        raise AssertionError()
    if not (bindings(0x3f47b60, t.read(0x3f47b60, 195), [(0xa0,)]) == [0x6488c00]):
        raise AssertionError()
    if not (t.rel[0x6488c00+24] == 0x44dc2b0):
        raise AssertionError()
    if not (t.fde[0x44dc2b0] == 0x44dc2c9):
        raise AssertionError()
    fmt = t.read(0x44dc2b0, 25)
    if not (bindings(0x44dc2b0, fmt, [(14,)]) == [0x7d0c8e]):
        raise AssertionError()
    if not (fmt[18:] == bytes.fromhex('ba18000000ffe0')):
        raise AssertionError()
    print('nested key', fmt.hex(), t.read(0x7d0c8e, 24))
    if not (t.read(0x7d0c8e, 24) == b'struct DestinationAndUsd'):
        raise AssertionError()
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    for key, size, control in [('Hash32', 1211, 1170), ('DestinationAndUsd', 1200, 1163)]:
        obj, fn = pick(objects, key, 'UserAndNonce', 'next_element_seed')
        name, body, fields, _, _ = fn
        _, short = pick(negative, key, 'UserAndNonce', 'next_element_seed')
        if not (len(short[1]) == control and len(body) == size):
            raise AssertionError()
        print(key, 'control', control, digest(short[1]), 'probe', size, digest(body))
    if not (census.byte_progress.compare(body, code, census.rows_for(fn))['relocation_qualified']):
        raise AssertionError()
    if not (bindings(A, code, fields) == DESTS):
        raise AssertionError()
    if not (not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    table = unwind(t, frame, obj, fn)
    caller_obj, caller = pick(objects, 'DestinationAndUsd', '4Rows', 'visit_seq')
    if not (len(caller[1]) == 704 and t.fde[PARENT]-PARENT == 705):
        raise AssertionError()
    if not (reference(caller_obj, caller[2][0][2]) == name):
        raise AssertionError()
    print('caller miss', len(caller[1]), digest(caller[1]))
    rels = census.rows_for(fn)
    for rel in rels:
        del rel['symbol']
    stats = census.byte_progress.compare(body, code, rels)
    names = []
    for (off, kind, sym, add), dest in zip(fields, DESTS, strict=True):
        label = reference(obj, sym)
        names.append(label)
        if not (add == -4 and body[off:off+4] == bytes(4)):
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
            elif dest in MISSES:
                n, m, role = MISSES[dest]
                child, = [f for o in objects for f in o.funcs if f[0] == label]
                if not (role in label and 'DestinationAndUsd' in label):
                    raise AssertionError()
                if not (len(child[1]) == n and t.fde[dest]-dest == m):
                    raise AssertionError()
                print('miss', hex(dest), n, m, digest(child[1]))
            else:
                hit = helper(t, objects, obj, sym, dest)
                if dest == 0x40002b0:
                    if not ('UserAndNonce' in label and hit[2].count(0x3fd1e90) == 2):
                        raise AssertionError()
                if dest == 0x458cd30:
                    if not ('DestinationAndUsd' in label and 'VecDeque' in label):
                        raise AssertionError()
        bad = bytearray(code)
        bad[off] ^= 1
        if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != DESTS):
            raise AssertionError()
    if not (names[29] == names[30]):
        raise AssertionError()
    for bad in (t.read(A+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
    print(hex(A), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=PARENT+0xd1,
               exception_table=table, bindings=DESTS, body_sha256=digest(body),
               target_body_sha256=digest(code), **stats)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 3):
        raise AssertionError()
    t = census.Target()
    print('node115', digest(t.raw))
    body, row = compare(t, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        if not ((HERE / name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()
