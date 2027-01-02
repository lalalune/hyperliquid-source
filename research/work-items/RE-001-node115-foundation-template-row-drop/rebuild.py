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
        if not (not p.samefile(q) and p.read_bytes() == q.read_bytes()):
            raise AssertionError()
        print('equal', p.name, digest(p.read_bytes()))
        objects.append(census.Obj(p))
    if not (len(objects) == 10):
        raise AssertionError()
    _, wrong = vector([census.Obj(p) for p in control.glob(pattern)])
    if not (len(wrong[1]) == 194):
        raise AssertionError()
    print('reversed', len(wrong[1]), digest(wrong[1]))
    obj, fn = vector(objects)
    name, body, fields, _, _ = fn
    frame, = [f for f in eh_frame_records(t.raw)[1] if f['start'] == A]
    if not (t.fde[A]-A == len(body) == 225):
        raise AssertionError()
    code = t.read(A, 225)
    if not (rebuild.Target().plt_import(RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    for parent, site, normal, landing in [(0x3762090, 0x4e1, 0x42e, 0x50f),
                                          (0x376d1b0, 0x26a, 0x13e, 0x22f)]:
        call(t, parent, site, A)
        call(t, parent, normal, VALUE)
        call(t, parent, landing, PAIR)
    if not (not census.operand_check(t, obj, fn, A)[1]):
        raise AssertionError()
    table = unwind(t, frame, obj, fn)
    rels = census.rows_for(fn)
    for rel in rels:
        del rel['symbol']
    stats = census.byte_progress.compare(body, code, rels)
    if not (stats['relocation_qualified'] and bindings(A, code, fields) == EDGES):
        raise AssertionError()
    names = []
    for (off, kind, sym, add), dest in zip(fields, EDGES, strict=True):
        label = reference(obj, sym)
        names.append(label)
        if not (add == -4 and body[off:off+4] == bytes(4)):
            raise AssertionError()
        if kind == 9:
            va, role = GOT[dest]
            if not (t.rel[dest] == va in t.fde and role in label):
                raise AssertionError()
        else:
            if not (kind == 4):
                raise AssertionError()
            if dest == RESUME:
                if not (label == '_Unwind_Resume'):
                    raise AssertionError()
            elif dest == VALUE:
                owner, value, targets = helper(t, objects, obj, sym, dest)
                if not ('8Template' in label and 'TemplateId' not in label):
                    raise AssertionError()
                if not (targets == [FREE]*6 + [0x3904070, FREE]*2):
                    raise AssertionError()
            else:
                if not (dest == PAIR and 'TemplateId' in label):
                    raise AssertionError()
                owner, pair, targets = helper(t, objects, obj, sym, dest)
                if not (targets == [FREE, VALUE]):
                    raise AssertionError()
                if not (reference(owner, pair[2][1][2]) == names[1]):
                    raise AssertionError()
                other = t.read(0x36d0f80, 40)
                if not (t.fde[0x36d0f80] == 0x36d0fa8):
                    raise AssertionError()
                if not (census.byte_progress.compare(pair[1], other, census.rows_for(pair))['relocation_qualified']):
                    raise AssertionError()
                if not (bindings(0x36d0f80, other, pair[2]) == [FREE, 0x36dfb00]):
                    raise AssertionError()
        bad = bytearray(code)
        bad[off] ^= 1
        if not (census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(A, bad, fields) != EDGES):
            raise AssertionError()
    for bad in (t.read(A+1, 225), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(body, bad, rels)['relocation_qualified']):
            raise AssertionError()
    for other in (0x3cf7fc0, 0x3d87f40, 0x44df760, 0x4dedde0, 0x51b8600, 0x594cdc0, 0x5b14870):
        if not (t.fde[other]-other == 225):
            raise AssertionError()
        raw = t.read(other, 225)
        if not (census.byte_progress.compare(body, raw, rels)['relocation_qualified']):
            raise AssertionError()
        targets = bindings(other, raw, fields)
        expected = EDGES.copy()
        if other >= 0x4dedde0:
            expected[1], expected[3] = 0x5b251f0, 0x5b113f0
        if not (targets == expected):
            raise AssertionError()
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
    # The existing layout model and this caller-specific model share bytes.
    prior = Path('research/work-items/RE-002-i3929-harness-same-extent-wave2/bodies.bin')
    registry = json.loads(Path('research/byte-windows.json').read_bytes())
    old, = [r for r in registry['windows'] if r['id'] == 'node115-i3929-hse2-36d3410']
    if not (old['target'] == 'node115'):
        raise AssertionError()
    if not ((old['start'], old['end']) == (row['start'], row['end'])):
        raise AssertionError()
    if not (old['target_body_sha256'] == row['target_body_sha256']):
        raise AssertionError()
    src = old['source']
    if not (src['path'] == str(prior) and src['body_sha256'] == digest(body)):
        raise AssertionError()
    if not (prior.read_bytes()[src['offset']:src['offset']+src['length']] == body):
        raise AssertionError()
    print('existing', old['id'], digest(body))
    census.HERE = HERE
    census.verify()
