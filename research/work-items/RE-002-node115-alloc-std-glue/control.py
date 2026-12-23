#!/usr/bin/env python3
"""Control for offline.log: compare the BTreeSet::from_iter and Map::fold of a build of this probe with node #115.

Usage: python3 control.py DIR, where DIR is the target directory of rebuild.py --build. Neither of these two is in
records.json: 0x15b54d0 is registered by RE-012-node115-startup-end-height-helpers, and the fold 0x155ca60 is not
equal. It also compares both builds of the filter with 0x15325d0 (only the cgu1 one is equal and recorded).
"""
from pathlib import Path
import importlib.util
import sys

spec = importlib.util.spec_from_file_location('p', Path(__file__).resolve().parent/'rebuild.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
built = p.functions(sys.argv[1])
target = p.insert.Target()
for start, want in ((0x15b54d0, 'btreeset_from_iter'), (0x155ca60, 'map_fold'), (0x15325d0, 'filter_next')):
    for name in sorted(built):
        if p.kind(name) != want:
            continue
        code, rows, table = p.rows.describe(built[name])
        size = len(target.body(start))
        try:
            p.compare(target, start, code, rows, table)
            print(want, hex(start), 'built', len(code), 'node', size, 'equal')
        except (KeyError, ValueError) as error:
            print(want, hex(start), 'built', len(code), 'node', size, 'rejected', str(error)[:90])
