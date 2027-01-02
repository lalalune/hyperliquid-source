"""Static checks for the address vote tuple seed and four candidate key types."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, data, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

A, PARENT, VALUE, VT = 0x3f5ab20, 0x37719e0, 0x4101a40, 0x647bb30
RESUME, FREE = 0x63f0a50, 0x64df4a0
DESTS = [0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x3fd1e90, 0x3ef3560,
         0x3f4cb30, VALUE, FREE, 0x3931db0, VT, 0x45a8f80, 0x458e100,
         FREE, 0x3f38b20, FREE, 0x4671240, VT, VT, 0x3ef2ab0, 0x647dd08,
         0x64df520, 0x647de00, 0x64df848, 0x647de00, 0x64df520, FREE, RESUME,
         FREE, RESUME, 0x3f36080, 0x3f36080, RESUME, 0x64df4c0]


def pick(objects, *tags):
    only, = [(obj, f) for obj in objects for f in obj.funcs
             if 'UniqueKeyState' in f[0] and all(tag in f[0] for tag in tags)]
    return only


def compare(t, dirs):
    objects, negative = load(dirs, 'vector.vector.*.rcgu.o')
    code = t.read(A, t.fde[A]-A)
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    if not (len(code) == 1236):
        raise AssertionError()
    call(t, 0x3c7fe70, 0xf1, PARENT)
    call(t, 0x3c7fe70, 0x232, 0x373bfb0)
    call(t, PARENT, 0xaf, A)
    call(t, PARENT, 0x17a, 0x3cbe8d0)
    call(t, 0x373bfb0, 0xf7, 0x3f4a300)
    call(t, 0x3f4a300, 0x97, VALUE)
    call(t, 0x373bfb0, 0x1e2, 0x3cbe8d0)
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    seeds = []
    for key in ('4H160', '10CValidator', '4User', '7Address'):
        # The nested voter is also Address, so select the first tuple field.
        tag = '8family_b'+key
        obj, fn = pick(objects, tag, 'next_element_seed')
        name, body, fields, _, _ = fn
        _, short = pick(negative, tag, 'next_element_seed')
        if not (len(short[1]) == (1173 if key == '4H160' else 1199)):
            raise AssertionError()
        print(key, 'control', len(short[1]), digest(short[1]), 'probe', len(body), digest(body))
        if key == '4H160':
            if not (len(body) == 1210):
                raise AssertionError()
            continue
        seeds.append(body)
        if not (census.byte_progress.compare(body, code, census.rows_for(fn))['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, code, fields) == DESTS):
            raise AssertionError()
        if not (not census.operand_check(t, obj, fn, A)[1]):
            raise AssertionError()
        table = unwind(t, frame, obj, fn)
        data(t, objects, obj, fields[9][2], VT, VT)
    if not (len(set(seeds)) == 1):
        raise AssertionError()
    if not (t.fde[PARENT] - PARENT == 553):
        raise AssertionError()
    caller_obj, caller = pick(objects, '8family_b7Address', '4Rows', 'visit_seq')
    if not (len(caller[1]) == 552):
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
            elif dest == VALUE:
                reader, = [f for o in objects for f in o.funcs if f[0] == label]
                if not (len(reader[1]) == 3265 and t.fde[dest]-dest == 3114):
                    raise AssertionError()
                print('value miss', len(reader[1]), digest(reader[1]))
            else:
                match = helper(t, objects, obj, sym, dest)
                if dest == 0x3f36080:
                    drop_owner, drop, targets = match
                    if not (targets == [FREE, 0x3931db0, 0x458e100, 0x3f38b20, FREE, FREE, RESUME]):
                        raise AssertionError()
                    for i, index in enumerate((8, 11, 13), 1):
                        if not (reference(drop_owner, drop[2][i][2]) == names[index]):
                            raise AssertionError()
        bad = bytearray(code)
        bad[off] ^= 1
        if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != DESTS):
            raise AssertionError()
    owner, value = pick(objects, 'next_value_seed')
    value_ref, = [s for x, k, s, d in value[2] if (x, k, d) == (0x98, 4, -4)]
    if not (reference(owner, value_ref) == names[6]):
        raise AssertionError()
    if not ('UniqueKeyState' in names[6] and 'HexBytes' in names[3]):
        raise AssertionError()
    if not (t.fde[0x3f4a300] - 0x3f4a300 == len(value[1]) == 189):
        raise AssertionError()
    shared = census.byte_progress.compare(value[1], t.read(0x3f4a300, 189), census.rows_for(value))
    if not (shared['relocation_qualified']):
        raise AssertionError()
    print('map helper qualified', shared['raw_equal_bytes'])
    for bad in (t.read(A+1, len(body)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
    print(hex(A), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=PARENT+0xaf,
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
