#!/usr/bin/env python3
"""Per-window summary of supplement.tsv: a window counts once, by its best compiled record (equal before padding)."""
import csv, collections, sys
best = {}
rank = {'equal': 0, 'padding': 1}
for r in csv.DictReader(open(sys.argv[1] if sys.argv[1:] else __import__("pathlib").Path(__file__).with_name("supplement.tsv")), delimiter='\t'):
    k = r['start']; v = r['unwind']
    if k not in best or rank.get(v, 9) < rank.get(best[k][1], 9):
        best[k] = (r['before'], v, int(r['size']))
c = collections.Counter(); b = collections.Counter()
for before, v, s in best.values():
    c[(before, v)] += 1; b[(before, v)] += s
for k in sorted(c): print(k, c[k], 'windows', b[k], 'bytes')
print('equal windows', sum(v for k, v in c.items() if k[1] == 'equal'), 'bytes', sum(v for k, v in b.items() if k[1] == 'equal'))
