#!/usr/bin/env python3
"""Blind placement of 19 snapshot drop windows of node #115: verify.py [--self-test] [--rebuild] [--write]

Placement rules are in deep.py; build, records and command line are those of raw_equal.py of the first wave.
"""
import copy
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import deep  # noqa: E402

raw_equal, closure = deep.raw_equal, deep.raw_equal.closure


def build(out, env):
    flags = ['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu', '-Copt-level=3',
             '-Coverflow-checks=yes', '--out-dir', out]
    closure.run([*flags, '--crate-type=rlib', '--crate-name=jem_shim', HERE / 'harness/jem_shim.rs'], env)
    closure.run([*flags, '--crate-name=drops', '-Clto=thin', '-Ccodegen-units=2', '-Csave-temps', '--extern',
                 f"jem_shim={out / 'libjem_shim.rlib'}", HERE / 'harness/drops.rs'], env)
    return [out]


def instance(obj, sec, offset, size, name):
    """Whether the function is the instance over the element type; replaces the literal test of raw_equal.py."""
    return any(name in text for names, *place in obj.functions() if place == [sec, offset, size] for text in names)


HARNESSES = {'drops': (build, 'drops')}
# window -> (harness, unit, element type). The 952-byte bodies differ in the element size, so their type is not a choice.
# The 187- and 194-byte bodies are the same for both types: there the type is an input, see README.md.
TYPES = {'Elem208': (0x1c539b0, 0x2428410, 0x24a9b70, 0x26a7c50, 0x2774b90, 0x2dd7600, 0x22f9a90, 0x5b0a170, 0x2480b30),
         'Elem200': (0x1c53d70, 0x2428930, 0x24aa210, 0x26a8140, 0x2775200, 0x2dd80f0, 0x22fa360, 0x5b0a760, 0x24832e0)}
WINDOWS = {0x230af10: ('drops', None, None), **{w: ('drops', None, t) for t, ws in TYPES.items() for w in ws}}


def controls(node, rows, bodies, common=raw_equal.controls):
    """The ten controls of raw_equal.py and three for the fields that rest on other functions."""
    common(node, rows, bodies)
    i = next(i for i, r in enumerate(rows) if 'sibling' in {f['rule'] for f in r['fields']})
    window = int(rows[i]['start'], 16)
    for name, change in {'sibling place': lambda f: f.update(copies=[f['copies'][0] + 1]),
                         'sibling value': lambda f: f.update(value=f['value'] ^ 16),
                         'sibling place in a window': lambda f: f.update(copies=[window + f['offset']])}.items():
        row = copy.deepcopy(rows[i])
        change(next(f for f in row['fields'] if f['rule'] == 'sibling'))
        raw_equal.reject(name, node, row, bodies[i])


raw_equal.placer.Placer, raw_equal.carries = deep.Placer, instance
raw_equal.verdict, raw_equal.controls = deep.verdict, controls

if __name__ == '__main__':
    sys.exit(raw_equal.main(HERE, 'verify', 'storage', WINDOWS, HARNESSES))
