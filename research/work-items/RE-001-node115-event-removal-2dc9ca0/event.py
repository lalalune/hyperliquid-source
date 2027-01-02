"""RE-001 #3906. Node #115 event-key L1Map removal and demotion."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-vote-membership-2d9a900'))
from search import c, fde_extents, linked, sha
from verify import callers, check_cie, helper, imports, unwind

START = 0x2dc9ca0
TARGETS = [0x1d65d20, 0x26dfaf0, 0x24c8690, 0x237ddd0, 0x24751d0, 0x24e31f0,
           0x2decb90, 0x63f0a50, 0x64df4c0]


def compare(root):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    if not (t.rel[TARGETS[-1]] == 0x1680cab):
        raise AssertionError()
    if not (callers(t, {START})[START] == [['0x2922b10', '0x2922ce0']]):
        raise AssertionError()
    if not (t.read(0x2922ce5, 11).hex() == '837c2408020f8430ffffff'):
        raise AssertionError()
    print('caller 0x2922ccb', t.read(0x2922ccb, 37).hex())
    if not (t.read(0x2dc9d3d, 7).hex() == '4883f8200f92c2'):
        raise AssertionError()
    frames = {r['start']: r for r in fde_extents.eh_frame_records(t.raw)[1]}
    models = []
    for path in sorted(root.glob('eth*.o')):
        obj = c.Obj(path)
        models.extend((obj, f) for f in obj.funcs)
    [(obj, fn)] = [(o, f) for o, f in models if '5L1Map' in f[0] and '6remove' in f[0]
                   and f[0].startswith('_RNvM')]
    source = fn[1]
    end = frames[START]['end']
    if not (end == t.fde[START] == START+len(source) == 0x2dc9fe8):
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
        if not (add == -4 and kind == (9 if dest == 0x64df4c0 else 4)):
            raise AssertionError()
        symbol = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
        label = c.demangle([symbol])[0]
        print(x, kind, add, label, hex(dest))
        field.update(destination=hex(dest), symbol=label)
        if not (source[x:x+4] == bytes(4)):
            raise AssertionError()
        struct.pack_into('<i', placed, x, dest+add-(START+x))
        if dest == 0x64df4c0:
            if not ('panic_in_cleanup' in label):
                raise AssertionError()
        elif dest == 0x63f0a50:
            if not (label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            [(unit, f)] = [(o, f) for o, f in models if f[0] == symbol]
            result = helper(t, unit, f, dest)
            if dest in (0x237ddd0, 0x24751d0):
                if not (result['status'] == 'length'):
                    raise AssertionError()
            else:
                if not (result['status'] == 'qualified'):
                    raise AssertionError()
                refs = linked(dest, t.read(dest, len(f[1])), c.rows_for(f))
                result['references'] = [hex(x) for x in refs]
            profiles = {0x24751d0: 4}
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
    if not (placed == body and len(helpers) == 7):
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
               caller='0x2922b10', call_site='0x2922ce0', operands=dict(counts),
               symbol='L1Map removal and demotion for event identifiers and 72-byte vote states',
               raw_equal_bytes=diff['raw_equal_bytes'], unwind=eh, relocations=fields,
               body_sha256=sha(source), target_body_sha256=sha(body))
    doc = dict(target_sha256=c.SHA, crate='eth', windows_total=1,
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
