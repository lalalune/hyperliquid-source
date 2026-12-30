#!/usr/bin/env python3
"""Offline check of the fees data census (issue 3913). Reads node #115, RE-002 objects.tsv.xz and results.json."""
import importlib.util
import json
import lzma
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location('fees_data_objects_check', HERE.parent / 'check.py')
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
spec = importlib.util.spec_from_file_location('fees_data_census_build', HERE / 'build_compare.py')
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)

OPEN = {'0x444209': 'not reached by a paired function', '0x6493610': 'not reached by a paired function',
        '0x6452bc8': 'callee', '0x64690b0': 'callee'}


def validate(results, node):
    objs = build.scope()
    rows = results['rows']
    assert set(rows) == {'0x%x' % a for a in objs}, 'scope differs from objects.tsv.xz'
    tags = {'fees-census-' + b[0] for b in build.BUILDS} | {t for _, ts in build.SUBPACKETS for t in ts}
    assert set(results['builds']) == {b[0] for b in build.BUILDS}
    for a, row in rows.items():
        va = int(a, 16)
        assert (row['size'], row['kind']) == objs[va], a
        if 'text' in row:
            assert node.read(va, row['size']).decode() == row['text'], a
        assert set(row['builds']) <= tags, a
        best = min(row['builds'].values(), key=lambda v: build.RANK.get(v, 9), default=None)
        assert row['verdict'] == (best or 'not reached by a paired function'), a
    open_rows = {a: r['verdict'] for a, r in rows.items() if r['verdict'] != 'equal'}
    assert open_rows == OPEN, open_rows
    eq = [r for r in rows.values() if r['verdict'] == 'equal']
    assert results['objects'] == len(rows) and results['bytes'] == sum(r['size'] for r in rows.values())
    assert results['equal_objects'] == len(eq) and results['equal_bytes'] == sum(r['size'] for r in eq)
    return results


def main():
    results = json.loads((HERE / 'results.json').read_text(encoding="utf-8"))
    node = base.Node(base.NODE)
    r = validate(results, node)
    by = {}
    for row in r['rows'].values():
        if row['verdict'] == 'equal':
            tag = min(row['builds'], key=lambda t: (row['builds'][t] != 'equal', t))
            by[tag] = by.get(tag, 0) + 1
    print(f"{r['equal_objects']} of {r['objects']} fees-exclusive objects equal a build, {r['equal_bytes']} of {r['bytes']} bytes")
    print('open: ' + ', '.join(f'{a} {v}' for a, v in sorted(OPEN.items())))
    print('OK')
    return 0


if __name__ == '__main__':
    sys.exit(main())
