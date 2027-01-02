"""Static checks for the margin tuple, conversion and cleanup argument."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, data, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

A, PARENT, MAP, VT = 0x3f78ce0, 0x3778e00, 0x375da20, 0x647cdd0
RESUME, FREE, CONVERT = 0x63f0a50, 0x64df4a0, 0x64e4ce8
DESTS = [0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x3ef32a0, 0x3f4cb30, 0x3ef3560,
         0x40ff620, FREE, CONVERT, 0x3f400d0, VT, 0x45a8f80, 0x3f38b20,
         FREE, 0x4671240, VT, VT, 0x3ef2ab0, 0x647dd08, 0x64df520, 0x647de00,
         0x64df848, 0x647de00, 0x64df520, FREE, RESUME, 0x3f2eef0,
         0x3f2eef0, RESUME, 0x64df4c0]
MISSES = {0x40ff620: (3758, 3756, 'MarginTableSerde'),
          0x3f400d0: (74, 203, 'drop_in_place'),
          0x3f2eef0: (200, 326, '6Result')}
SHARED = [0x64e6698, 0x3da6b50, FREE, 0x3cb6450, 0x79dce8, 0x46f3240, FREE,
          RESUME, 0x36de940, 0x64df4c0, 0x36d22b0, RESUME, 0x64df4c0]


def pick(objects, *tags):
    only, = [(obj, f) for obj in objects for f in obj.funcs
             if all(tag in f[0] for tag in tags)]
    return only


def check_related(t, a, fn, expected):
    n = t.fde[a]-a
    if not (len(fn[1]) == n):
        raise AssertionError()
    code = t.read(a, n)
    stats = census.byte_progress.compare(fn[1], code, census.rows_for(fn))
    if not (stats['relocation_qualified'] and bindings(a, code, fn[2]) == expected):
        raise AssertionError()
    print(hex(a), digest(fn[1]), stats['raw_equal_bytes'], n, [hex(d) for d in expected])


def compare(t, dirs):
    objects, negative = load(dirs, 'margin.margin.*.rcgu.o')
    code = t.read(A, t.fde[A]-A)
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    if not (len(code) == 1039):
        raise AssertionError()
    call(t, 0x3caac10, 0xf1, PARENT)
    call(t, 0x3caac10, 0x232, MAP)
    call(t, PARENT, 0xce, A)
    call(t, MAP, 0xf8, 0x3f4a540)
    call(t, 0x3f4a540, 0x93, 0x40ff620)
    call(t, A, 0x23c, 0x40ff620)
    call(t, A, 0x319, 0x3f400d0)
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    obj, fn = pick(objects, 'MarginTableId', 'next_element_seed')
    name, body, fields, _, _ = fn
    if not (len(body) == 1039 and bindings(A, code, fields) == DESTS):
        raise AssertionError()
    if not (not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    table = unwind(t, frame, obj, fn)
    ctrl_obj, ctrl = pick(negative, 'MarginTableId', 'next_element_seed')
    if not (len(ctrl[1]) == len(code)):
        raise AssertionError()
    wrong = census.byte_progress.compare(ctrl[1], code, census.rows_for(ctrl))
    if not (wrong['non_relocation_difference_offsets'] == [0x315]):
        raise AssertionError()
    if not (ctrl[1][0x311:0x316] == bytes.fromhex('488d7c2410')):
        raise AssertionError()
    if not (code[0x311:0x316] == bytes.fromhex('488d7c2418')):
        raise AssertionError()
    if not ('MarginTableId' in reference(ctrl_obj, ctrl[2][9][2])):
        raise AssertionError()
    print('control', digest(ctrl[1]), wrong['raw_equal_bytes'], wrong['non_relocation_difference_offsets'])
    print('cleanup argument', ctrl[1][0x311:0x316].hex(), code[0x311:0x316].hex())

    seq_obj, seq = pick(objects, 'MarginTableId', '4Rows', 'visit_seq')
    map_obj, mp = pick(objects, 'MarginTableId', '4Rows', 'visit_map')
    check_related(t, PARENT, seq, [A] + SHARED)
    check_related(t, MAP, mp, [0x3f479f0, 0x3f4c8f0, 0x3f4a540] + SHARED)
    if not (reference(seq_obj, seq[2][0][2]) == name):
        raise AssertionError()
    value_name = reference(map_obj, mp[2][2][2])
    value_obj, value = pick(objects, value_name)
    check_related(t, 0x3f4a540, value, [0x3ef1a90, 0x40ff620, CONVERT, 0x647dd08, 0x64df520])
    for i, j in [(1, 6), (2, 8)]:
        if not (reference(value_obj, value[2][i][2]) == reference(obj, fields[j][2])):
            raise AssertionError()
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
        if dest == CONVERT:
            if not (kind == 9 and 'take_table' in label):
                raise AssertionError()
            if not (t.rel[CONVERT] == 0x3896d80 in t.fde):
                raise AssertionError()
        elif kind == 9:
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
                child, = [f for o in (objects if sym.name else [obj]) for f in o.funcs if f[0] == label]
                if not (role in label and 'MarginTable' in label):
                    raise AssertionError()
                if not (len(child[1]) == n and t.fde[dest]-dest == m):
                    raise AssertionError()
                print('miss', hex(dest), n, m, digest(child[1]))
            else:
                helper(t, objects, obj, sym, dest)
        bad = bytearray(code)
        bad[off] ^= 1
        if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != DESTS):
            raise AssertionError()
    if not (names[26] == names[27] and 'MarginTableId' not in names[9]):
        raise AssertionError()
    if not ('NonZeroVisitor' in names[3]):
        raise AssertionError()
    for bad in (t.read(A+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
    print(hex(A), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=PARENT+0xce,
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
