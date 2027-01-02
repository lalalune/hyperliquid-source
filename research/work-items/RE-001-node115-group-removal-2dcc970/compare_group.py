"""RE-001 #3906. Node #115 32-byte key L1Map removal and demotion."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, fde_extents, linked, sha
from verify import callers, check_cie, helper, imports, unwind

START = 0x2dcc970
TARGETS = [0x64dfb50, 0x24c87d0, 0x26e06a0, 0x234cae0, 0x247d530, 0x24e3a70,
           0x2dfd4b0, 0x63f0a50, 0x64df4c0]
CALLS = [['0x2e157c0', '0x2e174b7'], ['0x2e1f9b0', '0x2e1fbe9']]


def compare(root):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    if not (t.rel[TARGETS[-1]] == 0x1680cab):
        raise AssertionError()
    if not (callers(t, {START})[START] == CALLS):
        raise AssertionError()
    for _, site in CALLS:
        a = int(site, 16)
        print('caller', site, t.read(a-21, 44).hex())
    if not (t.read(0x2e1fbf8, 8).hex() == '48398424f8010000'):
        raise AssertionError()
    if not (t.read(0x2dccbfe, 4).hex() == '4883f820'):
        raise AssertionError()
    if not (t.read(0x2dccdd8, 5).hex() == '488d7c2430'):
        raise AssertionError()
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    models = []
    for path in sorted(root.glob('hash*.o')):
        obj = c.Obj(path)
        models.extend((obj, f) for f in obj.funcs)
    [(obj, fn)] = [(o, f) for o, f in models if '5L1Map' in f[0] and '6remove' in f[0]
                   and f[0].startswith('_RNvM')]
    source = fn[1]
    end = frames[START]['end']
    if not (end == t.fde[START] == START+len(source) == 0x2dccdf0):
        raise AssertionError()
    fields = c.rows_for(fn)
    body = t.read(START, len(source))
    diff = c.byte_progress.compare(source, body, fields)
    if not (diff['relocation_qualified'] and linked(START, body, fields) == TARGETS):
        raise AssertionError()
    counts, errors, _ = c.operand_check(t, obj, fn, START)
    if not (not errors):
        raise AssertionError()
    name = c.demangle([fn[0]])[0]
    print(name, sha(source), sha(body), diff)
    print(hex(START), body.hex())
    eh = unwind(t, obj, fn, frames[START])
    eh['cie_hex'] = check_cie(t, obj, fn, frames[START])
    print(eh)
    helpers = {}
    placed = bytearray(source)
    for dest, field, (x, kind, sym, add) in zip(TARGETS, fields, fn[2], strict=True):
        if not (add == -4 and kind == (9 if dest in (0x64df4c0, 0x64dfb50) else 4)):
            raise AssertionError()
        symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        label = c.demangle([symbol])[0]
        print(x, kind, add, label, hex(dest))
        field.update(destination=hex(dest), symbol=label)
        if not (source[x:x+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into('<i', placed, x, dest+add-(START+x))
        if dest == 0x64dfb50:
            if not (label == 'memcmp'):
                raise AssertionError()
        elif dest == 0x64df4c0:
            if not ('panic_in_cleanup' in label):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            [(unit, f)] = [(o, f) for o, f in models if f[0] == symbol]
            result = helper(t, unit, f, dest)
            if dest == 0x247d530:
                if not (result['status'] == 'code' and result['differences'] == [141]):
                    raise AssertionError()
            elif dest in (0x234cae0, 0x2dfd4b0):
                if not (result['status'] == 'length'):
                    raise AssertionError()
            else:
                if not (result['status'] == 'qualified'):
                    raise AssertionError()
                refs = linked(dest, t.read(dest, len(f[1])), c.rows_for(f))
                result['references'] = [hex(x) for x in refs]
            profiles = {0x2dfd4b0: 16, 0x247d530: 5}
            if dest in profiles:
                units = profiles[dest]
                candidates = []
                for path in sorted((root / f'profile{units}').glob('*.o')):
                    other = c.Obj(path)
                    for g in other.funcs:
                        if len(g[1]) == t.fde[dest]-dest and c.demangle([g[0]])[0] == label:
                            trial = helper(t, other, g, dest)
                            if trial['status'] == 'qualified':
                                candidates.append((other, g, trial))
                if not (candidates):
                    raise AssertionError()
                other, g, trial = candidates[0]
                trial['units'] = units
                trial['references'] = [hex(a) for a in linked(
                    dest, t.read(dest, len(g[1])), c.rows_for(g))]
                result['separate_build'] = trial
            helpers[hex(dest)] = result
            print(result)
    if not (placed == body and len(helpers) == 6):
        raise AssertionError()

    [control] = [f for path in (root/'control').glob('hash*.o')
                 for f in c.Obj(path).funcs if '5L1Map' in f[0] and '6remove' in f[0]
                 and f[0].startswith('_RNvM')]
    missed = c.byte_progress.compare(control[1], body, c.rows_for(control))
    print('without group and row roots', sha(control[1]), missed)
    if not (missed['non_relocation_difference_offsets'] == [1132]):
        raise AssertionError()
    if not (control[1][1132] == 32 and body[1132] == 48):
        raise AssertionError()

    def accept(a, code):
        return (c.byte_progress.compare(source, code, fields)['relocation_qualified']
                and linked(a, code, fields) == TARGETS)

    for delta in (-1, 1):
        if not (not accept(START+delta, t.read(START+delta, len(body)))):
            raise AssertionError()
    for i in range(len(body)):
        changed = bytearray(body)
        changed[i] ^= 1
        if not (not accept(START, changed)):
            raise AssertionError()
    same = t.bylen[len(source)]
    hits = [a for a in same if c.byte_progress.compare(
        source, t.read(a, len(source)), fields)['relocation_qualified']]
    print('equal lengths', len(same), 'qualified', list(map(hex, hits)))
    if not ([a for a in hits if accept(a, t.read(a, len(source)))] == [START]):
        raise AssertionError()
    print('rejected shifts and flips', len(body))
    row = dict(start=START, end=end, rust_symbol=name, comparison=diff,
               component='foundation', dependency=None, offset=0, helpers=helpers,
               calls=CALLS, operands=dict(counts),
               symbol='L1Map removal and demotion for 32-byte keys and 88-byte grouped values',
               raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
               body_sha256=sha(source), target_body_sha256=sha(body))
    doc = dict(target_sha256=c.SHA, crate='hash', windows_total=1,
               bytes_total=len(source), raw_equal_bytes=row['raw_equal_bytes'],
               unique_bodies=1, windows=[row])
    return {'bodies.bin': source, 'census.json': (json.dumps(doc, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    for file, data in compare(args.root).items():
        print(file, sha(data))
        if args.write:
            (HERE/file).write_bytes(data)
        else:
            if not ((HERE/file).read_bytes() == data):
                raise AssertionError()
