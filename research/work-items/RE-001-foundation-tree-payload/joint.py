"""Follow actual object symbols through one consuming iterator and its cleanup paths."""
import json
from pathlib import Path
import sys

if len(sys.argv) != 2:
    print(f"usage: {sys.argv[0]} <arg1>", file=sys.stderr)
    raise SystemExit(2)

from census import PACKET, fields, guard, load, unwind, v

COLLECT, VALUE, STEP, GUARD, DROP = 0x2362530, 0x2437be0, 0x244cd00, 0x2431ed0, 0x24808e0
CHAIN = {
    COLLECT: {0x12b: STEP, 0x19a: STEP, 0x1d2: VALUE, 0x1dd: STEP, 0x245: DROP,
              0x261: DROP, 0x27b: GUARD, 0x2a0: STEP, 0x2d5: VALUE, 0x2e0: STEP, 0x303: GUARD},
    DROP: {0x11: STEP, 0x42: VALUE, 0x4d: STEP, 0x69: GUARD},
    GUARD: {0x11: STEP, 0x42: VALUE, 0x4d: STEP},
}


def guard_cfi(o, f, target, frame):
    _, code, _, section, offset = f
    assert offset == 0 and code == o.bytes(section)
    eh, = [i for i, s in enumerate(o.sections) if s.name == '.eh_frame']
    rel = o.relocs[eh]
    p, = [x-8 for x, (k, sym, add) in rel.items()
          if sym['st_shndx'] == section and k == 2 and add == 0]
    assert p+17 not in rel and frame['lsda'] is None
    b, q = o.bytes(eh), frame['fde']
    data = b[p+12:p+4+v.i32(b, p)]
    assert data[:5] == len(code).to_bytes(5, 'little')
    assert data == target.raw[q+12:q+4+v.i32(target.raw, q)]
    print('guard CFI', data[5:].hex())


def follow(objects, t, index, control):
    root, = [f[0] for o in objects for f in o.funcs if '3vec14spec_from_iter' in f[0]
             and '3map8IntoIter' in f[0] and '6Record' in f[0]]
    names = {COLLECT: root}
    for a in (COLLECT, DROP, GUARD, STEP, VALUE):
        (o, f), = [(o, f) for o in objects for f in o.funcs if f[0] == names[a]]
        name, code, refs, _, _ = f
        print(hex(a), len(code), v.sha(code), name)
        if control and a == VALUE:
            assert len(code) == 185
            return
        assert len(code) == index[a]['end']-a == t.fde[a]-a
        raw = t.read(a, len(code))
        stats = v.compare(code, raw, fields(f))
        assert stats['relocation_qualified']
        print('raw / fixed', stats['raw_equal_bytes'], stats['non_relocation_bytes'])
        if a in (COLLECT, VALUE):
            packet = PACKET if a == VALUE else PACKET.parent / 'RE-001-foundation-consuming-tree'
            doc = json.loads((packet/'census.json').read_bytes())
            assert doc['target_sha256'] == v.SHA
            rec, = [r for r in doc['records'] if r['start'] == a]
            assert rec['source_body_sha256'] == v.sha(code) and rec['relocations'] == fields(f)
            assert rec['unwind'] == unwind(o, f, t, index[a])
            assert [guard['rel32'](raw, a, x) for x, *_ in refs] == [
                r['destination'] for r in rec['references']]
        if a == GUARD:
            guard_cfi(o, f, t, index[a])
        if a in (STEP, DROP) and not control:
            u = unwind(o, f, t, index[a])
            assert u['object_lsda'] == u['target_lsda']
            assert u['object_cfi'] == u['target_cfi'] + ('00000000' if a == DROP else '')
            print('unwind', u)
        if a == COLLECT and not control:
            # The vector cleanup has the right stride but a different first argument.
            va = 0x2313020
            sym, = [sym for x, k, sym, add in refs if (x, k, add) == (0x285, 4, -4)]
            vf, = [g for obj in objects for g in obj.funcs if g[0] == sym.name]
            assert guard['rel32'](raw, a, 0x285) == va
            assert len(vf[1]) == t.fde[va] - va == 194
            dst = t.read(va, 194)
            miss = v.compare(vf[1], dst, fields(vf))
            assert not miss['relocation_qualified'] and miss['non_relocation_difference_offsets'][0] == 0x16
            assert [guard['rel32'](dst, va, i) for i in (0x31, 0x91)] == [0x230eae0]*2
            print('vector', sym.name, vf[1][22:32].hex(), dst[22:32].hex(), miss)
        for x, dest in CHAIN.get(a, {}).items():
            (_, k, sym, add), = [r for r in refs if r[0] == x]
            label = sym.name or o.sections[sym['st_shndx']].name
            label = label.removeprefix('.text.')
            assert k == 4 and add == -4 and raw[x-1] == 0xe8
            assert guard['rel32'](raw, a, x) == dest
            assert names.setdefault(dest, label) == label
            print('call', hex(a+x-1), hex(dest))
    assert not control


def tuple_cleanup(root, t, index):
    vec, row = 0x2313020, 0x230eae0
    objects, hashes = load(root/'a')
    assert not (root/'a').samefile(root/'b') and hashes == load(root/'b')[1]
    print('tuple model', hashes)

    def vector(objs):
        (o, f), = [(o, f) for o in objs for f in o.funcs
                   if 'drop_in_placeI' in f[0] and '3VecTy' in f[0] and '6Record' in f[0]]
        return o, f

    obj, fn = vector(objects)
    _, alt = vector(load(root/'control')[0])
    assert fn[0] == alt[0] and len(alt[1]) == 92
    print('import limit 10', len(alt[1]), v.sha(alt[1]))
    raw = t.read(vec, 194)
    assert len(fn[1]) == len(raw) == t.fde[vec] - vec
    calls = [row, 0x64df4a0, row, 0x64df4a0, 0x63f0a50, 0x64df4c0]
    roles = ['drop_in_placeTy', 'sdallocx', 'drop_in_placeTy', 'sdallocx',
             '_Unwind_Resume', 'panic_in_cleanup']
    for (x, k, sym, add), dest, role in zip(fn[2], calls, roles, strict=True):
        assert add == -4 and role in sym.name
        assert k == (9 if dest in (0x64df4a0, 0x64df4c0) else 4)
        assert guard['rel32'](raw, vec, x) == dest
        print('vector field', hex(x), k, hex(dest), sym.name)
    assert t.rel[0x64df4a0] == 0x635de30 and t.rel[0x64df4c0] == 0x1680cab
    name, = {sym.name for x, _, sym, _ in fn[2] if x in (0x31, 0x91)}
    (child, drop), = [(o, f) for o in objects for f in o.funcs if f[0] == name]
    doc = json.loads((PACKET.parent/'RE-001-foundation-record-drop/census.json').read_bytes())
    rec, = [r for r in doc['records'] if r['start'] == row]
    assert doc['target_sha256'] == v.SHA and v.sha(drop[1]) == rec['source_body_sha256']
    assert fields(drop) == rec['relocations']
    for (x, _, sym, _), ref in zip(drop[2], rec['references'], strict=True):
        label = sym.name or child.sections[sym['st_shndx']].name
        assert label.removeprefix('.text.') == ref['symbol'].removeprefix('.text.')
        assert guard['rel32'](t.read(row, 206), row, x) == ref['destination']
    for a, o, f in ((vec, obj, fn), (row, child, drop)):
        assert len(f[1]) == t.fde[a] - a
        dst = t.read(a, len(f[1]))
        stats = v.compare(f[1], dst, fields(f))
        assert stats['relocation_qualified']
        u = unwind(o, f, t, index[a])
        assert u['object_lsda'] == u['target_lsda']
        print(hex(a), v.sha(f[1]), len(dst), stats['raw_equal_bytes'], stats['non_relocation_bytes'], u)
        assert u['object_cfi'] == u['target_cfi']
    # Independently reject redirected row drops even when the object mask agrees.
    for x in (0x31, 0x91):
        bad = bytearray(raw)
        bad[x] ^= 1
        assert v.compare(fn[1], bad, fields(fn))['relocation_qualified']
        assert guard['rel32'](bad, vec, x) != row
    print('rejected two masked row redirects')


if __name__ == '__main__':
    root = Path(sys.argv[1])
    assert __debug__ and not (root/'a').samefile(root/'b')
    target = v.state.Target()
    assert v.sha(target.raw) == v.SHA
    frames = {f['start']: f for f in v.eh_frame_records(target.raw)[1]}
    objects, hashes = load(root/'a')
    assert hashes == load(root/'b')[1]
    print(v.SHA, hashes)
    follow(objects, target, frames, False)
    controls, digests = load(root/'control')
    print('control', digests)
    follow(controls, target, frames, True)
    tuple_cleanup(root/'tuple', target, frames)
