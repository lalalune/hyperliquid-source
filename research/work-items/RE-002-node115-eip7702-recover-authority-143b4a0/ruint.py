#!/usr/bin/env python3
"""ruint.py SOURCE...: text at every z_vendor/ruint panic position of node #115 in each given ruint release."""
import re, struct, sys
from pathlib import Path
import rebuild

t = rebuild.census.Target()
positions = set()
for a, p in t.rel.items():
    q = t.read(a, 24)
    if len(q) == 24:
        n, line, column = struct.unpack_from('<QII', q, 8)
        name = t.read(p, n) if 20 < n < 200 else b''
        if b'z_vendor/ruint/' in name:
            positions.add((name.decode().split('ruint/')[1], line, column))
# An expression that can panic starts there: an index, slice, checked arithmetic, shift, assertion or unwrap.
START = re.compile(r"(\w[\w.:]*(\([^()]*\))?(\[|\s*([-+*/%]|<<|>>)=?\s)|\(|[a-z_]+!|unwrap|expect|split_at|copy_from|-)")
for source in map(Path, sys.argv[1:]):
    good = []
    for name, line, column in sorted(positions):
        path = source / name
        rows = path.read_text().split('\n') if path.is_file() else []
        row = rows[line - 1] if line <= len(rows) else ''
        at = row[column - 1:]
        fresh = column == 1 or not re.match(r'\w', row[column - 2:column - 1] or ' ')
        good.append(bool(at.strip()) and fresh and bool(START.match(at)))
        if source.name == 'ruint-1.20.0':
            print(f'  {name} {line}:{column} {at[:60]}')
    print(source.name, sum(good), 'of', len(good))
