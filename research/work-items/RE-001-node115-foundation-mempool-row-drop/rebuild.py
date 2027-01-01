"""RE-001 #3906. Distinguish the mempool transaction and time-pair drop arguments."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, digest, eh_frame_records,
                     helper, load, rebuild, reference, unwind)

ROW, TX = 0x36d35d0, 0x3d85960
SEQ, MAP = 0x37725a0, 0x375d140
RESUME, FREE, CLEAN = 0x63f0a50, 0x64df4a0, 0x64df4c0


def select(objects, va, at, t, expected):
    tag = 'visit_seq' if va == SEQ else 'visit_map'
    obj, visitor = next((o, f) for o in objects for f in o.funcs if
                        all(s in f[0] for s in (tag, '4Rows', 'TransactionSigned', '4Time')))
    code = t.read(va, t.fde[va]-va)
    stats = census.byte_progress.compare(visitor[1], code, census.rows_for(visitor))
    assert stats['relocation_qualified']
    call(t, va, at, ROW)
    sym, = [s for x, k, s, add in visitor[2] if (x, k, add) == (at+1, 4, -4)]
    name = reference(obj, sym)
    assert all(s in name for s in ('drop_in_placeT', '7Address', '3Vec', '4Time', 'TransactionSigned'))
    (owner, fn), = [(o, f) for o in (objects if sym.name else [obj]) for f in o.funcs if f[0] == name]
    assert len(fn[1]) == 195
    delta = census.byte_progress.compare(fn[1], t.read(ROW, 195), census.rows_for(fn))
    assert delta['non_relocation_difference_offsets'] == expected
    print(tag, stats['raw_equal_bytes'], len(code), 'cleanup', digest(fn[1]), fn[1][22:31].hex(), expected)
    return owner, fn


def compare(t, dirs):
    objects, control = load(dirs, 'vector.vector.*.rcgu.o')
    frame, = [r for r in eh_frame_records(t.raw)[1] if r['start'] == ROW]
    assert rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'
    for va, at in [(0x3733df0, 0x3af), (0x376b890, 0x2cb), (0x376f350, 0x2ab)]:
        call(t, va, at, ROW)
    for group, expected in [(control, list(range(22, 31))), (objects, [])]:
        obj, fn = select(group, SEQ, 0x212, t, expected)
        other, twin = select(group, MAP, 0x33c, t, expected)
        assert other is obj and twin[0] == fn[0]
        for x in (0x31, 0x91):
            sym, = [s for i, k, s, ad in fn[2] if (i, k, ad) == (x, 4, -4)]
            label = reference(obj, sym)
            assert 'TransactionSigned' in label and ('4Time' in label) == bool(expected)
            print('drop', hex(x), census.demangle([label])[0])
            assert helper(t, group, obj, sym, TX) is None

    code = t.read(ROW, t.fde[ROW]-ROW)
    dests = [TX, FREE, TX, FREE, RESUME, CLEAN]
    assert bindings(ROW, code, fn[2]) == dests
    assert not census.operand_check(t, obj, fn, ROW)[1]
    table = unwind(t, frame, obj, fn)
    fields = census.rows_for(fn)
    for field in fields:
        del field['symbol']
    stats = census.byte_progress.compare(fn[1], code, fields)
    assert stats['relocation_qualified']
    names = []
    for (x, kind, sym, add), dest in zip(fn[2], dests, strict=True):
        label = reference(obj, sym)
        names.append(label)
        assert add == -4 and fn[1][x:x+4] == bytes(4)
        if dest in (FREE, CLEAN):
            va, role = GOT[dest]
            assert kind == 9 and t.rel[dest] == va in t.fde and role in label
        elif dest == RESUME:
            assert kind == 4 and label == '_Unwind_Resume'
        print(hex(ROW+x), code[x:x+4].hex(), kind, hex(dest), label)
        bad = bytearray(code)
        bad[x] ^= 1
        assert census.byte_progress.compare(fn[1], bad, fields)['relocation_qualified']
        assert bindings(ROW, bad, fn[2]) != dests
    assert names[0] == names[2]
    for bad in (t.read(ROW+1, len(code)), bytes([code[0]^1])+code[1:]):
        assert not census.byte_progress.compare(fn[1], bad, fields)['relocation_qualified']
    for va in (0x3d55930, 0x452ea50, 0x485fac0, 0x57daa90, 0x594ceb0):
        alt = t.read(va, t.fde[va]-va)
        assert census.byte_progress.compare(fn[1], alt, fields)['relocation_qualified']
        tx = TX if va in (0x3d55930, 0x452ea50) else 0x5b11010
        assert bindings(va, alt, fn[2]) == [tx, FREE, tx, FREE, RESUME, CLEAN]
        print('control', hex(va), hex(tx))
    print(hex(ROW), stats['raw_equal_bytes'], len(code), table)
    row = dict(**frame, symbol=census.demangle([fn[0]])[0], mangled=fn[0],
               relocations=fields, names=names, exception_table=table, bindings=dests,
               body_sha256=digest(fn[1]), target_body_sha256=digest(code), **stats,
               component='foundation', dependency='rust-core', offset=0,
               caller=MAP, site=MAP+0x33c)
    return fn[1], [row]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=3, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__ and len({p.resolve() for p in args.dirs}) == 3
    t = census.Target()
    print('node115', digest(t.raw))
    body, rows = compare(t, args.dirs)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(body),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), windows=rows)
    for name, blob in [('bodies.bin', body), ('census.json', json.dumps(doc, indent=2, sort_keys=True).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(blob)
        assert (HERE / name).read_bytes() == blob
        print(name, digest(blob))
    # The existing layout model and this caller-specific model share bytes.
    prior = Path('research/work-items/RE-002-node115-tokio-vec-container-probes/bodies.bin')
    registry = json.loads(Path('research/byte-windows.json').read_bytes())
    old, = [r for r in registry['windows'] if r['id'] == 'node115-i3929-hse-36d35d0']
    row, = rows
    assert old['target'] == 'node115'
    assert (old['start'], old['end']) == (row['start'], row['end'])
    assert old['target_body_sha256'] == row['target_body_sha256']
    src = old['source']
    assert src['path'] == str(prior) and src['body_sha256'] == digest(body)
    assert prior.read_bytes()[src['offset']:src['offset']+src['length']] == body
    print('existing', old['id'], digest(body))
    census.HERE = HERE
    census.verify()
