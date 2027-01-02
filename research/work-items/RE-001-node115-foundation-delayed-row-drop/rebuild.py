"""RE-001 #3906. Check the delayed row cleanup actually referenced by both visitors."""
import argparse
import importlib.util
import json
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('delayed', HERE.parent / 'RE-001-node115-foundation-json-delayed-pair/rebuild.py')
d = importlib.util.module_from_spec(spec)
spec.loader.exec_module(d)
from compare import census, digest, bindings, reference, unwind


def compare(t, dirs):
    objects, negative = d.load(dirs[:3], 'vector.vector.*.rcgu.o')
    ext = [census.Obj(p) for p in dirs[3].glob('vector.vector.*.rcgu.o')]
    frames = {r['start']: r for r in d.eh_frame_records(t.raw)[1] if r['start'] in d.EDGES}
    a = d.PAIR
    if not (d.rebuild.Target().plt_import(d.RESUME) == '_Unwind_Resume'):
        raise AssertionError()
    callees = []
    for target, tag, site, grow in ((d.SEQ, 'visit_seq', 0x1e8, 0xfd),
                                    (d.MAP, 'visit_map', 0x2f5, 0x1a0)):
        d.call(t, target, site, a)
        obj, caller = d.pick(objects, '4Rows', tag, '4Time')
        old, unused = d.pick(negative, '4Rows', tag, '4Time')
        alt, external = d.pick(ext, '4Rows', tag, '4Time')
        if not (caller[1] == unused[1]):
            raise AssertionError()
        if not (len(caller[1])+1 == len(external[1]) == t.fde[target]-target):
            raise AssertionError()
        stats = census.byte_progress.compare(external[1], t.read(target, len(external[1])),
                                             census.rows_for(external))
        if not (stats['relocation_qualified']):
            raise AssertionError()
        for unit, fn, x, kind in [(obj, caller, grow, 4), (alt, external, grow+1, 9)]:
            sym, = [s for i, k, s, add in fn[2] if (i, k, add) == (x, kind, -4)]
            if not ('grow_one' in reference(unit, sym)):
                raise AssertionError()
        if not (bindings(target, t.read(target, len(external[1])), external[2]).count(0x64e64f8) == 1):
            raise AssertionError()
        if not (target+grow+5+int.from_bytes(t.read(target+grow+1, 4), 'little', signed=True) == 0x64e64f8):
            raise AssertionError()
        if not (t.rel[0x64e64f8] == 0x43bbc60 in t.fde):
            raise AssertionError()
        print(tag, 'local', len(caller[1]), 'external', stats['raw_equal_bytes'], len(external[1]),
              'growth', hex(grow), 'target slot 0x64e64f8', hex(t.rel[0x64e64f8]))
        owner, child = d.link(objects, obj, caller, site)
        callees.append((owner, child))
        other, short = d.link(negative, old, unused, site)
        _, long = d.link(ext, alt, external, site+1)
        if not ((len(short[1]), len(child[1]), len(long[1])) == (165, 195, 209)):
            raise AssertionError()
        for unit, fn, expected in [(other, short, 0), (owner, child, 2)]:
            if not (sum('6Action' in reference(unit, s) for _, _, s, _ in fn[2]) == 2):
                raise AssertionError()
            ins = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            strides = [hex(i.address) for i in ins.disasm(fn[1], 0)
                       if i.mnemonic in ('lea', 'add') and '0x148' in i.op_str]
            print('cleanup', hex(site), len(fn[1]), digest(fn[1]), 'advances', strides)
            if not (len(strides) == expected):
                raise AssertionError()
    (obj, fn), (second, twin) = callees
    if not (obj is second and fn[0] == twin[0]):
        raise AssertionError()
    if not ('drop_in_placeT' in fn[0] and '4Time' in fn[0] and 'DelayedAction' in fn[0]):
        raise AssertionError()
    if not (not census.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    table = unwind(t, frames[a], obj, fn)
    code = t.read(a, t.fde[a]-a)
    if not (bindings(a, code, fn[2]) == d.EDGES[a]):
        raise AssertionError()
    names = []
    for (x, kind, sym, add), dest in zip(fn[2], d.EDGES[a], strict=True):
        label = reference(obj, sym)
        names.append(label)
        if not (add == -4 and fn[1][x:x+4] == bytes(4)):
            raise AssertionError()
        if dest == d.ACTION:
            if not (kind == 4 and label == d.action_symbol(objects)):
                raise AssertionError()
            hook, = [g for o in objects for g in o.funcs if g[0] == label]
            if not (len(hook[1]) == 61 and t.fde[dest]-dest == 4365):
                raise AssertionError()
        elif dest == d.RESUME:
            if not (kind == 4 and label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            va, role = d.GOT[dest]
            if not (kind == 9 and t.rel[dest] == va in t.fde and role in label):
                raise AssertionError()
        print(hex(a+x), code[x:x+4].hex(), kind, hex(dest), label)
    fields = census.rows_for(fn)
    for field in fields:
        del field['symbol']
    stats = census.byte_progress.compare(fn[1], code, fields)
    if not (stats['relocation_qualified']):
        raise AssertionError()
    for x, *_ in fn[2]:
        bad = bytearray(code)
        bad[x] ^= 1
        if not (census.byte_progress.compare(fn[1], bad, fields)['relocation_qualified']):
            raise AssertionError()
        if not (bindings(a, bad, fn[2]) != d.EDGES[a]):
            raise AssertionError()
    for bad in (t.read(a+1, len(code)), bytes([code[0]^1])+code[1:]):
        if not (not census.byte_progress.compare(fn[1], bad, fields)['relocation_qualified']):
            raise AssertionError()
    for va in (0x3d54010, 0x452bd10, 0x484ea90, 0x57d6cd0, 0x5945590):
        other = t.read(va, t.fde[va]-va)
        if not (census.byte_progress.compare(fn[1], other, fields)['relocation_qualified']):
            raise AssertionError()
        action = d.ACTION if va in (0x3d54010, 0x452bd10) else 0x5b1d0f0
        if not (bindings(va, other, fn[2]) == [action, d.FREE, action, d.FREE, d.RESUME, d.CLEAN]):
            raise AssertionError()
        print('control', hex(va), hex(action))
    print(hex(a), stats['raw_equal_bytes'], len(code), table)
    row = dict(**frames[a], symbol=census.demangle([fn[0]])[0], mangled=fn[0],
               relocations=fields, names=names, exception_table=table, bindings=d.EDGES[a],
               body_sha256=digest(fn[1]), target_body_sha256=digest(code), **stats,
               component='foundation', dependency='rust-core', offset=0,
               caller=d.SEQ, site=d.SEQ+0x1e8)
    return fn[1], [row]


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=4, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__ and len({p.resolve() for p in args.dirs}) == 4):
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
    # The existing layout model and this caller-specific model share bytes.
    prior = Path('research/work-items/RE-002-node115-tokio-vec-container-probes/bodies.bin')
    registry = json.loads(Path('research/byte-windows.json').read_bytes())
    old, = [r for r in registry['windows'] if r['id'] == 'node115-i3929-hse-36cd9e0']
    row, = rows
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
