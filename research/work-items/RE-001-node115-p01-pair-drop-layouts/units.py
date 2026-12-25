#!/usr/bin/env python3
"""Negative results for the S5<P5> model: rebuild it with other codegen-unit counts for the s5 crate.

  units.py 1 4 16    print, per count, the compiled size of drop_in_place::<S5<P5<u64>>> and whether it equals
                     node 115 0x5a3ded0 (365 bytes) outside relocation fields. Static: the node is never run.
"""
import importlib.util
import re
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rebuild', HERE / 'rebuild.py')
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)
START = 0x5a3ded0
ITEM = next(f for f in rb.SPEC['functions'] if START in [int(x, 16) for x in f['targets']])


def one(node, units):
    for c in rb.SPEC['crates']:
        if c['name'] == 's5':
            c['flags'] = [f for f in c['flags'] if not f.startswith('-Ccodegen-units=')] + [f'-Ccodegen-units={units}']
    with tempfile.TemporaryDirectory() as tmp:
        rb.rustc(Path(tmp))
        objects = [rb.Object(p.read_bytes()) for p in sorted(Path(tmp).glob('*.rcgu.o'))]
    find = {name: o for o in objects for name in o.fn}
    name, = [n for n in find if re.search(ITEM['user'], n)]
    code, rows = find[name].function(name)
    end = node.fde[START]['end']
    if len(code) != end - START:
        return f'{len(code)} bytes, node {end - START}: extent differs'
    result = rb.compare(code, node.at(START, len(code)), [{k: r[k] for k in rb.FIELD} for r in rows])
    wrong = len(result['non_relocation_difference_offsets'])
    return f'{len(code)} bytes, {wrong} differing bytes outside relocation fields'


def main(counts):
    node = rb.Node()
    for units in counts:
        print(f's5 -Ccodegen-units={units}: {one(node, int(units))}')


if __name__ == '__main__':
    main(sys.argv[1:] or ['1', '4', '16'])
