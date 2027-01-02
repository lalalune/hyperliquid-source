"""Node-runtime windows of the registry by FDE extent and best unwind verdict, before and after this sweep (#3927, #11364).
Run from the repository root: coverage.py [OUT.tsv]. Reads research/byte-windows.json and its shards, never the catalogue.
'before' takes the prior column of this packet's results.tsv for its own rows; 'after' is the best verdict over every ledger."""
import json, sys, collections, csv
from pathlib import Path
sys.path.insert(0, 'tools')
import unwind_compare_115 as uc, unwind_registry as ur

def _strict_object_pairs_264_2334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj


PACKET = Path('research/work-items/RE-002-i11364-unwind-sweep-node-runtime')
t = uc.load_target()
m = ur.import_ledgers(t)
idx = json.load(open('research/byte-windows.json'), object_pairs_hook=_strict_object_pairs_264_2334)
ws = list(idx['windows'])
for s in idx['shards']:
    ws += json.load(open(s), object_pairs_hook=_strict_object_pairs_264_2334)['windows']
mine = {int(r['start'], 16): r for r in csv.DictReader(open(PACKET / 'results.tsv'), delimiter='\t')}
before, after, rows = collections.Counter(), collections.Counter(), []
for w in sorted(ws, key=lambda w: w['start']):
    if w.get('target', 'node115') != 'node115' or w.get('component') != 'node-runtime':
        continue
    f = t.fdes.get(w['start'])
    full = bool(f and f['end'] == w['end'])
    a = m.get(w['start'], {}).get('result', 'none')
    b = a
    if w['start'] in mine:
        p = mine[w['start']]['prior']
        b = 'none' if p == '-' else p
    dep = 'dependency' if w.get('dependency') else 'first-party'
    before[(dep, full, b)] += 1
    after[(dep, full, a)] += 1
    rows.append((hex(w['start']), w['end'] - w['start'], dep, full, b, a))
print('windows', len(rows))
for k in sorted(set(before) | set(after), key=str):
    print(k, 'before', before[k], 'after', after[k])
if len(sys.argv) > 1:
    open(sys.argv[1], 'w').write('\n'.join('\t'.join(map(str, r)) for r in rows) + '\n')
