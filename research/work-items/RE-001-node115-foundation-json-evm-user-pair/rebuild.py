"""Static checks for the EVM user tuple seed and its two candidate callers."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, data, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

A, PARENT, VALUE, VT = 0x3f4f0b0, 0x3773a20, 0x3fdede0, 0x647bf90
RESUME, FREE = 0x63f0a50, 0x64df4a0
DESTS = [0x3f4cb30, 0x3ef1a90, 0x3f4cb30, 0x3fd1e90, 0x3ef3560,
         0x3f4cb30, VALUE, FREE, VT, 0x45a8f80, 0x3f38b20, FREE,
         0x4671240, VT, VT, 0x3ef2ab0, 0x647dd08, 0x64df520,
         0x647de00, 0x64df848, 0x647de00, 0x64df520, FREE, RESUME,
         0x3f1ed40, 0x3f1ed40, RESUME, 0x64df4c0]


def pick(objects, *tags):
    only, = [(obj, f) for obj in objects for f in obj.funcs
             if 'EvmUserState' in f[0] and all(tag in f[0] for tag in tags)]
    return only


def compare(t, dirs):
    objects, negative = load(dirs, 'evm.evm.*rcgu.o')
    code = t.read(A, t.fde[A]-A)
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == A]
    assert len(code) == 1051
    call(t, 0x3c75790, 0xf1, PARENT)
    call(t, PARENT, 0xa6, A)
    call(t, PARENT, 0x17a, 0x3cbf7f0)
    call(t, 0x3758b60, 0x122, 0x3f4a880)
    call(t, 0x3f4a880, 0x8d, VALUE)
    call(t, 0x3758b60, 0x238, 0x3cbf7f0)
    assert rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'
    seeds = []
    for key, size in [('10CValidator', 506), ('4User', 504)]:
        obj, fn = pick(objects, key, 'next_element_seed')
        name, body, fields, _, _ = fn
        seeds.append(body)
        slot, off, _ = obj.referent(fields[8][2], 0)
        assert off == 0 and key in obj.relocs[slot][24][1].name
        data(t, objects, obj, fields[8][2], VT, VT)
        _, short = pick(negative, key, 'next_element_seed')
        assert len(short[1]) == 1005
        print('control', key, len(short[1]), digest(short[1]))
        owner, caller = pick(objects, key, '4Rows', 'visit_seq')
        edge = caller[2][0]
        assert reference(owner, edge[2]) == name
        assert len(caller[1]) == size
        print('parent', key, size, digest(caller[1]), hex(edge[0]))
        stats = census.byte_progress.compare(body, code, census.rows_for(fn))
        assert stats['relocation_qualified']
        assert bindings(A, code, fields) == DESTS
    assert seeds[0] == seeds[1]
    assert t.fde[PARENT] - PARENT == 504 and edge[0] == 0xa7
    cmp = census.byte_progress.compare(caller[1], t.read(PARENT, 504), census.rows_for(caller))
    assert cmp['relocation_qualified']
    print('parent qualified', cmp['raw_equal_bytes'])
    assert not census.operand_check(t, obj, fn, A)[1]
    table = unwind(t, frame, obj, fn)
    rels = census.rows_for(fn)
    for rel in rels:
        del rel['symbol']
    stats = census.byte_progress.compare(body, code, rels)
    names = []
    for (off, kind, sym, add), dest in zip(fields, DESTS, strict=True):
        label = reference(obj, sym)
        names.append(label)
        assert add == -4 and body[off:off+4] == bytes(4)
        if kind == 9:
            va, role = GOT[dest]
            assert t.rel[dest] == va in t.fde and role in label
        elif kind == 2:
            data(t, objects, obj, sym, dest, VT)
        else:
            assert kind == 4
            if dest == RESUME:
                assert label == '_Unwind_Resume'
            else:
                helper(t, objects, obj, sym, dest)
        bad = bytearray(code)
        bad[off] ^= 1
        assert census.byte_progress.compare(body, bad, rels)['relocation_qualified']
        assert bindings(A, bad, fields) != DESTS
    owner, value = pick(objects, 'next_value_seed')
    value_ref, = [s for x, k, s, d in value[2] if (x, k, d) == (0x8e, 4, -4)]
    assert reference(owner, value_ref) == names[6]
    assert 'EvmUserState' in names[6] and 'HexBytes' in names[3]
    assert t.fde[0x3f4a880] - 0x3f4a880 == len(value[1]) == 179
    shared = census.byte_progress.compare(value[1], t.read(0x3f4a880, 179), census.rows_for(value))
    assert shared['relocation_qualified']
    print('map helper qualified', shared['raw_equal_bytes'])
    for bad in (t.read(A+1, len(body)), bytes([code[0]^1])+code[1:]):
        assert not census.byte_progress.compare(body, bad, rels)['relocation_qualified']
    print(hex(A), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='vendored-crates',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, caller=PARENT, site=PARENT+0xa6,
               exception_table=table, bindings=DESTS, body_sha256=digest(body),
               target_body_sha256=digest(code), **stats)
    return body, row


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 3
    t = census.Target()
    print('node115', digest(t.raw))
    body, row = compare(t, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=1, bytes_total=len(body),
               raw_equal_bytes=row['raw_equal_bytes'], windows=[row])
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        assert (HERE / name).read_bytes() == blob
        print(name, digest(blob))
    census.HERE = HERE
    census.verify()
