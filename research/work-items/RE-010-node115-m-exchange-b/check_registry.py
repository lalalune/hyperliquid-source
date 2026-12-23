"""Check candidate ranges against a pre-integration checkout."""
import json
from pathlib import Path

rows = json.loads(Path(__file__).with_name('candidates.json').read_bytes())['data_windows']
covered = set()
for row in rows:
    a = row['address']
    covered.update(range(a,a+row['size']))
assert len(covered) == sum(r['size'] for r in rows) == 2175
index = json.loads(Path('research/data-windows.json').read_bytes())
count = 0
for shard in [None, *index['shards']]:
    doc = index if shard is None else json.loads(Path(shard).read_bytes())
    for row in doc['data_windows']:
        if row['target']=='node115':
            count += 1
            a = row['address']
            assert covered.isdisjoint(range(a,a+row['size'])), row['id']
print(len(rows),'disjoint candidates, no overlap with',count,'#115 data windows')
