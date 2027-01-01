"""RE-001 #3906. JSON sequence of zero-variant keys paired with times."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, destination, edge, fde_extents, frame_check, lea, sha
from levels import JSON, RESUME, SLOTS, imports, unwind

ENTRY, NEXT, SHRINK = 0x2803760, 0x1de5ef0, 0x24d26f0
ENUM, UNIT, OBJECT = 0x2831760, 0x1e1f930, 0x1deb410
PAIR = 'alt_state_decode::NoVoter, alt_state_decode::Time'
GROW, SORT, FREE = 0x64e69a8, 0x64e69b0, 0x64df4a0
SLOTS.update({GROW: 0x43bd2b0, SORT: 0x36fac10})
WANT = [GROW, NEXT, FREE, SHRINK, 0x5f7454, 0x2e322d0, SORT, FREE, RESUME]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for site in (0x1e469ad, 0x1e46d00):
        edge(t, 0x1e466f0, site, 0x2d5fd50)
    assert t.read(lea(t, 0x1e46c92), 6) == b'vkshvs'
    assert t.read(lea(t, 0x1e46fab), 3) == b'hvs'
    edge(t, 0x2d5fd50, 0x2d5fe41, ENTRY)
    edge(t, ENTRY, 0x28037d6, NEXT)
    edge(t, NEXT, 0x1de600d, ENUM)
    edge(t, ENUM, 0x28317c9, UNIT)
    edge(t, ENUM, 0x28317fa, OBJECT)
    for site in (0x1e1fa0b, 0x1deb4d9):
        assert lea(t, site) == 0x43fdff
    msg = b'\x11unknown variant `\xc0\x18`, there are no variants\0'
    assert t.read(0x43fdff, len(msg)) == msg
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    def compare(a, n, contains):
        assert frames[a]['end'] == t.fde[a] == a + n
        [(obj, fn)] = [(o, f) for o in objects for f in o.funcs
                       if len(f[1]) == n and contains in f[0] and 'NoVoter' in f[0]]
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        assert not bad
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        assert result['relocation_qualified']
        frame = frames[a]
        eh = unwind(t, obj, fn, frame) if frame['lsda'] else frame_check(t, frame, obj, fn)
        print(hex(a), hex(a+n), name)
        print('source', sha(fn[1]), 'target', sha(target))
        print('raw', result['raw_equal_bytes'], 'non-reloc', result['equal_non_relocation_bytes'])
        print('fields', *(f"{r['offset']}:{r['type']}:{hex(destination(a, target, r))}" for r in rel))
        print('CFI', eh['cfi_hex'], 'LSDA', eh.get('lsda_hex', 'absent'))
        return obj, fn, name, target, rel, result, eh, counts, literals

    obj, fn, name, target, rel, result, eh, counts, literals = compare(ENTRY, 509, 'visit_seq')
    assert JSON in name and PAIR in name and b'duplicate key' in literals
    bound = bindings(t, obj, fn, ENTRY, target, WANT)
    for i in (0, 1, 3, 6):
        assert PAIR in bound[i]['symbol']
    assert 'grow_one' in bound[0]['symbol'] and 'driftsort_main' in bound[6]['symbol']
    for a, n, tag in [(NEXT, 537, 'next_element_seed'), (SHRINK, 362, 'shrink_to'),
                      (ENUM, 285, 'deserialize_enum'), (UNIT, 296, 'variant_seed'),
                      (OBJECT, 290, 'variant_seed')]:
        _, _, symbol, _, _, _, _, _, _ = compare(a, n, tag)
        if a in WANT:
            assert bound[WANT.index(a)]['symbol'] == symbol
    for site in (ENTRY, 0x2803864, 0x280387f, 0x28038b4, 0x28038ed):
        corrupt = bytearray(target)
        corrupt[site-ENTRY] ^= 1
        assert not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']
    for r in rel:
        corrupt = bytearray(target)
        corrupt[r['offset']] ^= 1
        assert c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']
        try:
            bindings(t, obj, fn, ENTRY, corrupt, WANT)
        except AssertionError:
            continue
        raise AssertionError('redirected operand accepted')
    print('five byte mutations and nine redirections rejected')
    row = dict(start=ENTRY, end=t.fde[ENTRY], caller='0x2d5fd50', call_site='0x2d5fe41',
               component='foundation', dependency=None, rust_symbol=name,
               symbol='SmallMap<NoVoter, Time>::visit_seq empty-enum layout, JSON StrRead',
               body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=0,
               raw_equal_bytes=result['raw_equal_bytes'], comparison=result, operands=dict(counts),
               relocations=bound, unwind=eh)
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=1, bytes_total=len(target),
               raw_equal_bytes=result['raw_equal_bytes'], unique_bodies=1, windows=[row])
    for file, data in [('bodies.bin', fn[1]), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            assert (HERE / file).read_bytes() == data


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
