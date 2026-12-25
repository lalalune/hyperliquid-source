#!/usr/bin/env python3
"""Control for offline.log: compare alloy-trie storage_root_unhashed of a build of this probe with node #115 0x144b500.

Usage: python3 control.py DIR, where DIR is the target directory of rebuild.py --build (this packet, or a copy of it
with another Cargo.lock). The function is left out of records.json because it is not equal: this prints why.
"""
from pathlib import Path
import importlib.util
import re
import sys

spec = importlib.util.spec_from_file_location('p', Path(__file__).resolve().parent/'rebuild.py')
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
p.FAMILY = re.compile(r'(?:8ethereum21(?=storage_root_unhashed))(storage_root_unhashed)')
p.rows.kind = lambda symbol: 'storage_root_unhashed'
built = p.functions(sys.argv[1])
target = p.insert.Target()
for name in sorted(built):
    if not name.startswith('default/_RINvNtNt10alloy_trie4root8ethereum21storage_root_unhashed'):
        continue
    code, rows, table = p.rows.describe(built[name])
    want = len(target.body(0x144b500))
    try:
        p.compare(target, 0x144b500, code, rows, table)
        print('storage_root_unhashed 0x144b500 built', len(code), 'node', want, 'equal')
    except (KeyError, ValueError) as error:
        print('storage_root_unhashed 0x144b500 built', len(code), 'node', want, 'rejected', str(error)[:90])
