#!/usr/bin/env python3
"""The initializer of the build mode text, 0x1568de0 of node #115: verify.py [--self-test] [--rebuild] [--write]

Code and blind placement: raw_equal.py (RE-006-node115-transport-4of4-dec24-raw-equal-wave1) with the rules of deep.py
(RE-009-node115-storage-4of4-dec24-raw-equal-wave3) and the comparison of panic Locations by text of
RE-009-node115-storage-4of4-dec24-analyze-legacy. Unwind records: closure.py, kept in unwind/.
Nothing compiled is linked or run; the node is only parsed.
"""
import copy
import importlib.util
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    'legacy', HERE.parent / 'RE-009-node115-storage-4of4-dec24-analyze-legacy/verify.py')
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)

raw_equal, closure, deep = legacy.raw_equal, legacy.closure, legacy.deep
placer, require = raw_equal.placer, closure.require
WINDOW = 0x1568de0
CENSUS = HERE.parent / 'RE-002-node115-thinlto-std-vendor-census/census.json'
NEXT = '_RNvXsa_NtCsjrHSEGnQ3l9_3std3envNtB5_4ArgsNtNtNtNtCsgEmfK2I1SDS_4core4iter6traits8iterator8Iterator4next'


def build(out, env):
    return [closure.cargo(HERE / 'harness', out, dict(env, RUSTFLAGS='-Csave-temps -Clinker=true'))]


def census(node, symbol):
    """The slot of the one function that another packet compiled under this name and found equal in #115."""
    found = {r['start'] for r in json.loads(CENSUS.read_text())['records'] if r['symbol'] == symbol}
    require(len(found) == 1 and not node.is_measured(min(found)), f'{symbol}: {len(found)} functions in the census')
    slots = node.slots.get(found.pop(), ())
    require(len(slots) == 1, f'{symbol}: {len(slots)} slots')
    return next(iter(slots)) - 4


class Placer(legacy.Placer):
    """Two rules more than analyze-legacy.

    census    `Args::next` of #115 has another form than the one in this build. Its address comes from the packet that
              compiled that form, by the name of the symbol.
    near-ref  also where one other user of a function was found although the unit has its own copy: rustc gives every
              unit a copy of `<String as Display>::fmt`, so the user in the standard library names the copy there.
    """

    def place(self, obj, sec, offset, size, start):
        rows = super().place(obj, sec, offset, size, start)
        fields = {at - offset: (index, add) for at, (_, index, add) in obj.relocations(sec).items()}
        for r in rows:
            index, add = fields[r[0]]
            if r[3] == '' and r[2] == NEXT:
                r[3:] = ['census', census(self.node, r[2]), []]
            elif r[3] == 'witness' and r[1] == placer.PC32 and self.symbol(obj, index)[5] in (placer.FUNC, placer.SECTION):
                copies = self.values(obj, r[1], index, add)
                refs = self.node.references({v - add for v in copies})
                r[3:] = ['near-ref', min((abs(p - start), v) for v in copies for p in refs.get(v - add, ()))[1],
                         sorted(copies)]
        return rows


def verdict(node, row, body):
    row = dict(row, fields=[dict(f) for f in row['fields']])
    for f in row['fields']:
        if f['rule'] == 'census':
            require(census(node, f['symbol']) == f['value'], f"{row['start']}+{f['offset']:#x}: another function")
            f['rule'] = 'content'
    deep.verdict(node, row, body)


def controls(node, rows, bodies):
    COMMON(node, rows, bodies)
    f = next(i for i, f in enumerate(rows[0]['fields']) if f['rule'] == 'census')
    n = next(i for i, f in enumerate(rows[0]['fields']) if f['rule'] == 'near-ref')
    copies = rows[0]['fields'][n]['copies']
    nearest = min(copies, key=lambda v: abs(v - WINDOW))
    for name, i, change in (('census: other function', f, {'symbol': NEXT.replace('4next', '9size_hint')}),
                            ('census: other slot', f, {'value': rows[0]['fields'][f]['value'] + 8}),
                            ('near-ref: nearest copy', n, {'value': nearest})):
        row = copy.deepcopy(rows[0])
        require(row['fields'][i] != dict(row['fields'][i], **change), f'{name}: changes nothing')
        row['fields'][i].update(change)
        raw_equal.reject(name, node, row, bodies[0])


HARNESSES = {'text': (build, 'app')}
WINDOWS = {WINDOW: ('text', None, None)}
COMMON = legacy.controls.__defaults__[0]  # those of raw_equal.py
placer.Placer, raw_equal.verdict, raw_equal.controls = Placer, verdict, controls

if __name__ == '__main__':
    (HERE / 'unwind').mkdir(exist_ok=True)
    raw_equal.main(HERE, 'verify', 'foundation', WINDOWS, HARNESSES)
    closure.main(HERE / 'unwind', 'foundation', {WINDOW: 'text'}, {'text': build})
