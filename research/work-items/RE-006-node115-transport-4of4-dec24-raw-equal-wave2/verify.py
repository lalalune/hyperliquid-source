#!/usr/bin/env python3
"""Blind placement of eleven maybe_block_in_place windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in sole.py; build, records and command line are those of raw_equal.py of the first wave.
"""
import copy
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sole  # noqa: E402
import raw_equal  # noqa: E402

closure, placer, require = raw_equal.closure, raw_equal.placer, raw_equal.require
SOURCE = {name: closure.WI / f'RE-012-i3911-{name}' for name in (
    'rwlock-maybe-block-in-place', 'net-utils-maybe-block-in-place-wave2', 'net-utils-maybe-block-in-place-wave3')}
RWLOCK, WAVE2, WAVE3 = SOURCE

# Source positions of #115 that the harness lines stand for, from the READMEs of the source packets. Inputs, not results.
BLOCK, LOCK = ('base/src/u.rs', 531, 9), ('net_utils/src/rw_lock.rs', 125, 37)
DECODED = ('z_forks/bincode-fork/src/lib.rs', 171, 22)
sole.SITES.update({(f'{RWLOCK}/lib.rs', 13, 9): BLOCK, (f'{RWLOCK}/lib.rs', 75, 13): LOCK,
                   (f'{RWLOCK}/lib.rs', 95, 13): LOCK, (f'{WAVE2}/lib.rs', 15, 9): BLOCK,
                   (f'{WAVE2}/lib.rs', 137, 13): LOCK, (f'{WAVE3}/lib.rs', 18, 9): BLOCK,
                   (f'{WAVE3}/lib.rs', 118, 22): DECODED})
sole.ROLES.update({'with_scheduler': 'with_scheduler', 'worker_scope': 'lock scope', 'decode': 'decode',
                   'drop_in_place': 'drop'})
placer.Placer, placer.fill = sole.Placer, sole.fill


def build(name, shape=None):
    """The compile steps of the source packet, with tokio built from the repository."""
    def run(out, env):
        deps = closure.cargo(HERE / 'harness/tokio', out / 'deps', env)
        tokio, = deps.glob('libtokio-*.rlib')
        made = out / 'made'
        made.mkdir()
        flags = ['--edition=2024', '-Copt-level=3', '-Ccodegen-units=4', '-Coverflow-checks=yes', '-Csave-temps',
                 '--out-dir', made, '-L', f'dependency={deps}']
        shapes = ['--cfg', shape, '--check-cfg', 'cfg(shape_1232, shape_1364, shape_1368, shape_1447)'] if shape else []
        closure.run(['rustc', '+1.95.0', '--crate-name', 'blocking', '--crate-type', 'rlib', *shapes, *flags,
                     '-Cembed-bitcode=yes', '-Crelocation-model=pie', '--extern', f'tokio={tokio}',
                     SOURCE[name] / 'lib.rs'], env)
        closure.run(['rustc', '+1.95.0', '--crate-name', 'driver', *flags, '-Clto=thin',
                     '--extern', f"blocking={made / 'libblocking.rlib'}", SOURCE[name] / 'driver.rs'], env)
        return [made]
    return run


HARNESSES = {'rwlock': (build(RWLOCK), 'driver'), 'wave2': (build(WAVE2), 'driver'),
             'wave3-1364': (build(WAVE3, 'shape_1364'), 'driver'), 'wave3-1368': (build(WAVE3, 'shape_1368'), 'driver')}
WINDOWS = {**dict.fromkeys((0x4e44fd0, 0x4e462b0, 0x4e46b50, 0x4e47060, 0x4e47ca0), ('rwlock', None, None)),
           **dict.fromkeys((0x4e45700, 0x4e47570, 0x4e483d0, 0x4e49110), ('wave2', None, None)),
           0x4e48760: ('wave3-1364', None, None), 0x4e4a1e0: ('wave3-1368', None, None)}
CALLEES = []


def verdict(node, row, body):
    """Raise ValueError unless the placed body follows from the record and equals #115."""
    target, start, size = node.target, int(row['start'], 16), row['bytes']
    require(target.fdes.get(start, {}).get('end') == start + size, f'{start:#x}: not a complete FDE')
    at = target.secs['.text']['offset'] + start - target.secs['.text']['address']
    require(node.data[at:at + size] == b'\xcc' * size, f'{start:#x}: window is not blinded')
    compiled = bytes.fromhex(row['body'])
    require(len(compiled) == size, f'{start:#x}: body length')
    if not CALLEES:
        CALLEES.append(sole.Callees(target))
    alone = sorted({f['value'] + 4 for f in row['fields'] if f['rule'] == 'sole'})
    require(alone == CALLEES[0].only(start), f'{start:#x}: the functions only this window refers to are others')
    for f in row['fields']:
        where = f"{start:#x}+{f['offset']:#x}"
        if f['rule'] == 'sole':
            role = next((r for part, r in sole.ROLES.items() if part in f['symbol']), None)
            require(role and role in CALLEES[0].labels[f['value'] + 4], f'{where}: not a {role}')
        elif f['rule'] == 'sibling':
            place, = f['copies']
            require(not node.is_measured(place) and place + node.displacement(place) == f['value'],
                    f'{where}: the sibling names something else')
        elif f['rule'] == 'near-ref':
            refs = node.references({v + 4 for v in f['copies']})
            near = [(abs(p - start), v) for v in f['copies'] for p in refs[v + 4]]
            require(near and min(near)[1] == f['value'], f'{where}: value is not the choice of rule near-ref')
        else:
            require(f['rule'] in ('content', 'witness'), f'{where}: rule')
        if f['kind'] == placer.PLT32 and compiled[f['offset'] - 1] in (0xe8, 0xe9):
            to, plt = f['value'] + 4, target.secs['.plt']
            require(to in target.fdes or plt['address'] <= to < plt['address'] + plt['size'],
                    f'{where}: branch to {to:#x}, not an FDE start')
    placed = sole.fill(compiled, [(f['offset'], f['kind'], f['symbol'], f['rule'], f['value']) for f in row['fields']],
                       start)
    require(placed == body, f'{start:#x}: placed.bin is not the compiled body with the placed values')
    require(placed == target.body(start, size), f'{start:#x}: differs from #115')


def controls(node, rows, bodies):
    """Corruptions of one bit or one entry; every one must be rejected."""
    base, body = rows[0], bodies[0]

    def field(row, rule, kind=None):
        return next(f for f in row['fields'] if f['rule'] == rule and kind in (None, f['kind']))

    def code(row):
        damaged = bytearray.fromhex(row['body'])
        damaged[0] ^= 1
        row['body'] = damaged.hex()

    def swap(row):
        first = field(row, 'sole')
        second = next(f for f in row['fields'] if f['rule'] == 'sole' and f['value'] != first['value'])
        first['value'], second['value'] = second['value'], first['value']

    cases = {'placed value bit': lambda r: field(r, 'content').update(value=field(r, 'content')['value'] ^ 1),
             'thread-local offset bit': lambda r: field(r, 'witness', sole.GOTTPOFF).update(
                 value=field(r, 'witness', sole.GOTTPOFF)['value'] ^ 1),
             'callee bit': lambda r: field(r, 'sole').update(value=field(r, 'sole')['value'] ^ 16),
             'callees swapped': swap, 'compiled code bit': code,
             'sibling place': lambda r: field(r, 'sibling').update(copies=[field(r, 'sibling')['copies'][0] + 1]),
             'field removed': lambda r: r['fields'].remove(field(r, 'content')),
             'rule name': lambda r: field(r, 'content').update(rule=''),
             'window start': lambda r: r.update(start=hex(int(r['start'], 16) ^ 16)),
             'window size': lambda r: r.update(bytes=r['bytes'] - 1)}
    for name, damage in cases.items():
        row = copy.deepcopy(base)
        damage(row)
        raw_equal.reject(name, node, row, body)
    raw_equal.reject('placed.bin bit', node, base, bytes([body[0] ^ 1]) + body[1:])
    unblinded = copy.copy(node)
    unblinded.data = node.target.data
    raw_equal.reject('unblinded window', unblinded, base, body)
    require(not CALLEES[0].only(0), 'a function outside the C libraries has no reference at all')
    print('with no window left out, every function outside the C libraries has a reference')


raw_equal.verdict, raw_equal.controls = verdict, controls

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'transport', WINDOWS, HARNESSES))
