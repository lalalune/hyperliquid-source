#!/usr/bin/env python3
"""Per-scope change in placed+linked windows between the 107a7718e2 census and the current census.json."""
import json
from pathlib import Path

HERE = Path(__file__).parent


def merged(rows, prefix):
    t = {}
    for m in ('placed', 'linked'):
        for k, v in rows.get(prefix + '|' + m, {}).items():
            t[k] = t.get(k, 0) + v
    return t


old = json.loads((HERE / 'census-107a7718e2.json').read_text())['rows']
new = json.loads((HERE / 'census.json').read_text())['rows']
scopes = ['total', 'first-party', 'dependency'] + sorted({k.split('|')[0] for k in list(old) + list(new) if k.startswith('component:')})
cols = ('windows', 'bytes', 'raw_equal_bytes', 'no_unplaced_fallback_windows', 'no_unplaced_fallback_bytes')
print('scope', *('d_' + c for c in cols))
for s in scopes:
    a, b = merged(old, s), merged(new, s)
    d = [b.get(c, 0) - a.get(c, 0) for c in cols]
    if any(d):
        print(s, *d)
