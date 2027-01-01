"""RE-001 #3906. Node #115 L1Map first entry removal and demotion."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, fde_extents, linked, sha
from verify import callers, check_cie, helper, imports, unwind

START = 0x2dd0350
TARGETS = [0x26e1000, 0x2358e80, 0x2483b90, 0x246e3a0, 0x63f0a50, 0x64df4c0]


def compare(root):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    assert t.rel[TARGETS[-1]] == 0x1680cab
    assert callers(t, {START})[START] == [['0x2754e50', '0x2754f54']]
    assert t.read(0x2754f59, 8).hex() == '48837c24480074df'
    print('caller 0x2754f40', t.read(0x2754f40, 48).hex())
    assert t.read(0x2dd04ac, 4).hex() == '4883f920'
    assert t.read(0x2dd0630, 5).hex() == '488d7c2410'
    print('inner set group', t.read(0x2447fd0, 12).hex())
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    models = []
    for path in sorted(root.glob('set*.o')):
        obj = c.Obj(path)
        models.extend((obj, f) for f in obj.funcs)
    [(obj, fn)] = [(o, f) for o, f in models if '5L1Map' in f[0] and '9pop_first' in f[0]
                   and f[0].startswith('_RNvM')]
    source = fn[1]
    end = frames[START]['end']
    assert end == t.fde[START] == START+len(source) == 0x2dd0648
    fields = c.rows_for(fn)
    body = t.read(START, len(source))
    diff = c.byte_progress.compare(source, body, fields)
    assert diff['relocation_qualified'] and linked(START, body, fields) == TARGETS
    counts, errors, _ = c.operand_check(t, obj, fn, START)
    assert not errors
    name = c.demangle([fn[0]])[0]
    print(name, sha(source), sha(body), diff)
    print(hex(START), body.hex())
    eh = unwind(t, obj, fn, frames[START])
    eh['cie_hex'] = check_cie(t, obj, fn, frames[START])
    print(eh)
    helpers = {}
    placed = bytearray(source)
    for dest, field, (x, kind, sym, add) in zip(TARGETS, fields, fn[2], strict=True):
        assert add == -4 and kind == (9 if dest == 0x64df4c0 else 4)
        symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        label = c.demangle([symbol])[0]
        print(x, kind, add, label, hex(dest))
        field.update(destination=hex(dest), symbol=label)
        assert source[x:x+4] == bytes(4)
        struct.pack_into('<i', placed, x, dest+add-(START+x))
        if dest == 0x64df4c0:
            assert 'panic_in_cleanup' in label
        elif dest == 0x63f0a50:
            assert label == '_Unwind_Resume'
        else:
            [(unit, f)] = [(o, f) for o, f in models if f[0] == symbol]
            result = helper(t, unit, f, dest)
            if dest in (0x2358e80, 0x2483b90, 0x246e3a0):
                assert result['status'] == 'length'
            else:
                assert result['status'] == 'qualified'
                refs = linked(dest, t.read(dest, len(f[1])), c.rows_for(f))
                result['references'] = [hex(x) for x in refs]
            helpers[hex(dest)] = result
            print(result)
    assert placed == body and len(helpers) == 4

    def accept(a, code):
        return (c.byte_progress.compare(source, code, fields)['relocation_qualified']
                and linked(a, code, fields) == TARGETS)

    for delta in (-1, 1):
        assert not accept(START+delta, t.read(START+delta, len(body)))
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        assert not accept(START, changed)
    same = t.bylen[len(source)]
    hits = [a for a in same if c.byte_progress.compare(
        source, t.read(a, len(source)), fields)['relocation_qualified']]
    print('equal lengths', len(same), 'qualified', list(map(hex, hits)))
    assert [a for a in hits if accept(a, t.read(a, len(source)))] == [START]
    print('rejected shifts and flips', len(body))
    row = dict(start=START, end=end, rust_symbol=name, comparison=diff,
               component='foundation', dependency=None, offset=0, helpers=helpers,
               caller='0x2754e50', call_site='0x2754f54', operands=dict(counts),
               symbol='L1Map pop_first and demotion for u64 keys and sets of 20-byte items',
               raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
               body_sha256=sha(source), target_body_sha256=sha(body))
    doc = dict(target_sha256=c.SHA, crate='set', windows_total=1,
               bytes_total=len(source), raw_equal_bytes=row['raw_equal_bytes'],
               unique_bodies=1, windows=[row])
    return {'bodies.bin': source, 'census.json': (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    assert __debug__
    for file, data in compare(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            assert (HERE/file).read_bytes() == data
