#!/usr/bin/env python3
"""Print, per type of functions.tsv, how many functions have a window and which addresses (with length) do not,
then the windows of extra.tsv (functions outside the list, see discover.py) per component and dependency."""
import collections
import json

import census

t, fam = census.base.Target(), census.functions()
done = {w['start'] for w in json.loads((census.HERE / 'census.json').read_text(encoding="utf-8"))['windows']}
rows = collections.defaultdict(list)
extra = collections.Counter()
listed = {int(x.split('\t')[0], 16) for x in (census.HERE / 'functions.tsv').read_text(encoding="utf-8").splitlines()[1:]}
for a, (typ, comp, dep) in fam.items():
    if a in listed:
        rows[comp, typ].append(a)
    elif a in done:
        extra[comp, dep] += t.fde[a] - a
        extra[comp, dep, 'n'] += 1
for (comp, typ), v in sorted(rows.items()):
    hit = [a for a in v if a in done]
    miss = ' '.join(f'{a:x}:{t.fde[a] - a}' for a in v if a not in done)
    print(f'{comp} {typ}: {len(hit)} of {len(v)} functions, {sum(t.fde[a] - a for a in hit)} bytes; open: {miss or "none"}')
for (comp, dep) in sorted(k for k in extra if len(k) == 2):
    print(f'outside the list, {comp} {dep or "first-party"}: {extra[comp, dep, "n"]} functions, {extra[comp, dep]} bytes')
