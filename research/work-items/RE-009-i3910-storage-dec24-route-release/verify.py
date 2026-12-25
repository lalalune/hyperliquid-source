#!/usr/bin/env python3
"""Blind placement of the route release 0x2ddea30 of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are those of deep.py (RE-009-node115-storage-4of4-dec24-raw-equal-wave3); build, records and command
line are those of raw_equal.py (RE-006-node115-transport-4of4-dec24-raw-equal-wave1).
"""
import copy
from pathlib import Path
import shutil
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-009-node115-storage-4of4-dec24-raw-equal-wave3'))
import deep  # noqa: E402

raw_equal = deep.raw_equal
WINDOW = 0x2ddea30


def build(out, env):
    """The objects of the final link; the bitcode files next to them have the same suffix."""
    deps, objects = raw_equal.closure.cargo(
        HERE / 'harness', out / 'target', dict(env, CARGO_ENCODED_RUSTFLAGS='-Csave-temps')), out / 'objects'
    objects.mkdir()
    for path in deps.glob('route_tree-*.o'):
        with path.open('rb') as file:
            if file.read(4) == b'\x7fELF':
                shutil.copy(path, objects)
    return [objects]


def instance(obj, sec, offset, size, name):
    """Whether the function is the instance over the row type; replaces the literal test of raw_equal.py."""
    return any(name in text for names, *place in obj.functions() if place == [sec, offset, size] for text in names)


HARNESSES = {'route': (build, 'route_tree')}
# The code of the window does not show the row type, so the type is an input: 72-byte rows, see README.md.
ROWS72 = '..Route$LT$alloc..collections..btree..map..BTreeMap$LT$$LP$$u5b$u64$u3b$$u20$7$u5d$$C$$RP$'
WINDOWS = {WINDOW: ('route', None, ROWS72)}


def controls(node, rows, bodies, common=raw_equal.controls):
    """The ten controls of raw_equal.py and four for the fields that rest on another function."""
    common(node, rows, bodies)
    fields = rows[0]['fields']
    i = next(i for i, f in enumerate(fields) if f['rule'] == 'unanimous')
    for name, change in {'witness place': lambda f: f.update(copies=[f['copies'][0] + 1]),
                         'witness value': lambda f: f.update(value=f['value'] ^ 16),
                         'no witness': lambda f: f.update(copies=[]),
                         'witness in the window': lambda f: f.update(copies=[WINDOW + f['offset']])}.items():
        row = copy.deepcopy(rows[0])
        change(row['fields'][i])
        raw_equal.reject(name, node, row, bodies[0])


raw_equal.placer.Placer, raw_equal.carries = deep.Placer, instance
raw_equal.verdict, raw_equal.controls = deep.verdict, controls

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
