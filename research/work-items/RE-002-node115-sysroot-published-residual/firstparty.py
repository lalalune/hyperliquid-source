"""Hits whose registered window has no dependency tag: which body shapes they are (static read of hits.tsv and the registry)."""
import bisect
import collections
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('scan', HERE/'scan.py')
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
rows = [l.split('\t') for l in (HERE/'hits.tsv').read_text().splitlines()[1:]]
windows = sorted(((int(w['start']), int(w['end']), w) for w in scan.registry()), key=lambda x: x[:2])
starts = [w[0] for w in windows]
sizes, comps = collections.Counter(), collections.Counter()
for start, size, _, _ in rows:
    w = windows[bisect.bisect_right(starts, int(start, 16))-1][2]
    if w.get('dependency'):
        continue
    sizes[int(size)] += 1
    comps[w['component']] += 1
print('untagged windows over hits', sum(sizes.values()), 'bytes', sum(s*n for s, n in sizes.items()))
print('by size', dict(sorted(sizes.items())))
print('by component', dict(comps.most_common()))
