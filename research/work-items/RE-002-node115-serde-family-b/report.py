#!/usr/bin/env python3
"""Print, per type of functions.tsv, how many functions have a window and which addresses (with length) do not."""
import collections
import json

import census

t, fam = census.base.Target(), census.functions()
done = {w['start'] for w in json.loads((census.HERE / 'census.json').read_text())['windows']}
rows = collections.defaultdict(list)
for a, (typ, comp) in fam.items():
    rows[comp, typ].append(a)
for (comp, typ), v in sorted(rows.items()):
    hit = [a for a in v if a in done]
    miss = ' '.join(f'{a:x}:{t.fde[a] - a}' for a in v if a not in done)
    print(f'{comp} {typ}: {len(hit)} of {len(v)} functions, {sum(t.fde[a] - a for a in hit)} bytes; open: {miss or "none"}')
