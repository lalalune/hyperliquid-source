"""Bind the row vector to its exact Template and pair drop symbols."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-foundation-json-book-pairs'))
from compare import (GOT, bindings, call, census, digest, eh_frame_records,
                     helper, rebuild, reference, unwind)

A, VALUE, PAIR = 0x36d3410, 0x3d94740, 0x3d85db0
FREE, RESUME, CLEAN = 0x64df4a0, 0x63f0a50, 0x64df4c0
EDGES = [FREE, VALUE, FREE, PAIR, FREE, RESUME, CLEAN]


def vector(objects):
    one, = [(o, f) for o in objects for f in o.funcs if 'drop_in_place' in f[0]
            and 'TemplateId' in f[0] and '3Vec' in f[0]]
    return one


def compare(t, dirs):
    first, repeat, control = dirs
    objects = []
    pattern = 'template.template.*.rcgu.o'
    for p in sorted(first.glob(pattern)):
        q = repeat / p.name
        assert not p.samefile(q) and p.read_bytes() == q.read_bytes()
        print('equal', p.name, digest(p.read_bytes()))
        objects.append(census.Obj(p))
    assert len(objects) == 10
    _, wrong = vector([census.Obj(p) for p in control.glob(pattern)])
    assert len(wrong[1]) == 194
    print('reversed', len(wrong[1]), digest(wrong[1]))
    obj, fn = vector(objects)
    name, body, fields, _, _ = fn
    frame, = [f for f in eh_frame_records(t.raw)[1] if f['start'] == A]
    assert t.fde[A]-A == len(body) == 225
    code = t.read(A, 225)
    assert rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'
    for parent, site, normal, landing in [(0x3762090, 0x4e1, 0x42e, 0x50f),
                                          (0x376d1b0, 0x26a, 0x13e, 0x22f)]:
        call(t, parent, site, A)
        call(t, parent, normal, VALUE)
        call(t, parent, landing, PAIR)
    assert not census.operand_check(t, obj, fn, A)[1]
    table = unwind(t, frame, obj, fn)
    rels = census.rows_for(fn)
    for rel in rels:
        del rel['symbol']
    stats = census.byte_progress.compare(body, code, rels)
    assert stats['relocation_qualified'] and bindings(A, code, fields) == EDGES
    names = []
    for (off, kind, sym, add), dest in zip(fields, EDGES, strict=True):
        label = reference(obj, sym)
        names.append(label)
        assert add == -4 and body[off:off+4] == bytes(4)
        if kind == 9:
            va, role = GOT[dest]
            assert t.rel[dest] == va in t.fde and role in label
        else:
            assert kind == 4
            if dest == RESUME:
                assert label == '_Unwind_Resume'
            elif dest == VALUE:
                owner, value, targets = helper(t, objects, obj, sym, dest)
                assert '8Template' in label and 'TemplateId' not in label
                assert targets == [FREE]*6 + [0x3904070, FREE]*2
            else:
                assert dest == PAIR and 'TemplateId' in label
                owner, pair, targets = helper(t, objects, obj, sym, dest)
                assert targets == [FREE, VALUE]
                assert reference(owner, pair[2][1][2]) == names[1]
                other = t.read(0x36d0f80, 40)
                assert t.fde[0x36d0f80] == 0x36d0fa8
                assert census.byte_progress.compare(pair[1], other, census.rows_for(pair))['relocation_qualified']
                assert bindings(0x36d0f80, other, pair[2]) == [FREE, 0x36dfb00]
        bad = bytearray(code)
        bad[off] ^= 1
        assert census.byte_progress.compare(body, bad, rels)['relocation_qualified']
        assert bindings(A, bad, fields) != EDGES
    for bad in (t.read(A+1, 225), bytes([code[0]^1])+code[1:]):
        assert not census.byte_progress.compare(body, bad, rels)['relocation_qualified']
    for other in (0x3cf7fc0, 0x3d87f40, 0x44df760, 0x4dedde0, 0x51b8600, 0x594cdc0, 0x5b14870):
        assert t.fde[other]-other == 225
        raw = t.read(other, 225)
        assert census.byte_progress.compare(body, raw, rels)['relocation_qualified']
        targets = bindings(other, raw, fields)
        expected = EDGES.copy()
        if other >= 0x4dedde0:
            expected[1], expected[3] = 0x5b251f0, 0x5b113f0
        assert targets == expected
        print('prior', hex(other), [hex(x) for x in targets])
    print(hex(A), stats['raw_equal_bytes'], stats['equal_non_relocation_bytes'], len(fields))
    row = dict(**frame, component='foundation', dependency='rust-core',
               symbol=census.demangle([name])[0], mangled=name, offset=0,
               relocations=rels, names=names, callers=[0x3762090, 0x376d1b0],
               exception_table=table, bindings=EDGES, body_sha256=digest(body),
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
    # The existing layout model and this caller-specific model share bytes.
    prior = Path('research/work-items/RE-002-i3929-harness-same-extent-wave2/bodies.bin')
    registry = json.loads(Path('research/byte-windows.json').read_bytes())
    old, = [r for r in registry['windows'] if r['id'] == 'node115-i3929-hse2-36d3410']
    assert old['target'] == 'node115'
    assert (old['start'], old['end']) == (row['start'], row['end'])
    assert old['target_body_sha256'] == row['target_body_sha256']
    src = old['source']
    assert src['path'] == str(prior) and src['body_sha256'] == digest(body)
    assert prior.read_bytes()[src['offset']:src['offset']+src['length']] == body
    print('existing', old['id'], digest(body))
    census.HERE = HERE
    census.verify()
