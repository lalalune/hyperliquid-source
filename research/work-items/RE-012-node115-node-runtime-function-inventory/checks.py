"""Checks of inventory.tsv that do not use its own rules: the 99-function Location closure and the owners table."""
import collections, csv, json
from pathlib import Path

PACKET = Path(__file__).resolve().parent
inv = {int(r['start_va'], 16): r for r in csv.DictReader(open(PACKET / 'inventory.tsv'), delimiter='\t')}
rec = json.loads((PACKET.parent / 'RE-012-node115-node-runtime-closure/records.json').read_text())
fdes = rec['node_runtime_src_fdes']
where = collections.Counter(inv[int(f['start'], 16)]['set'] if int(f['start'], 16) in inv else 'absent' for f in fdes)
print('closure FDEs', len(fdes), dict(sorted(where.items())))
for f in fdes:
    va = int(f['start'], 16)
    if va not in inv or inv[va]['set'] not in ('A', 'B'):
        print('  closure FDE outside A/B', f['start'], f['size'], inv.get(va, {}).get('set', 'absent'), inv.get(va, {}).get('note', ''), f['source_files'])
disputed = collections.Counter(); size = collections.Counter()
for va, r in inv.items():
    if r['set'] == 'A' and r['owners_class'] == 'proved' and r['owners_owner'] != 'component:node-runtime':
        k = (r['owners_owner'].split(':')[0] + ':' + r['owners_owner'].split(':')[-1], r['owners_rule'])
        disputed[k] += 1; size[k] += int(r['size'])
print('A windows whose owners.tsv proved owner is not node-runtime', sum(disputed.values()), sum(size.values()))
for k, v in disputed.most_common():
    print(' ', v, size[k], k)
