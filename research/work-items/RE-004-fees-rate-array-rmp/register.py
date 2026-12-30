"""Extents that another shard already closes keep that row."""
import json
from pathlib import Path
from census import HERE, ROOT, WINDOW_PREFIX, LABELS, SHORT
from register_census_delta import register

index = ROOT / 'research/byte-windows.json'
shard = Path('research/byte-windows/dep-vendored-crates-06.json')
assert str(shard) in json.loads(index.read_bytes())['shards']
previous = json.loads((ROOT/shard).read_bytes())['windows']
rows = {w['start']: w for w in previous if w['id'].startswith(WINDOW_PREFIX)}
assert set(LABELS)-{SHORT} <= set(rows)
for v, w in rows.items():
    assert w['component'] == 'fees' and w['dependency'] == 'vendored-crates'
    assert w['evidence'] == str(HERE.relative_to(ROOT) / 'census.json') or (
        w.get('comparison_mode') != 'extent-mismatch' or
        w['evidence'] == 'research/work-items/RE-004-fees-rate-tuple/census.json')
register(HERE)
doc = json.loads(index.read_bytes())
fp = json.loads((ROOT/shard).read_bytes())
added = [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
assert [w['start'] for w in added] == list(LABELS)
for i, w in enumerate(added):
    if w['start'] in rows and rows[w['start']].get('comparison_mode') != 'extent-mismatch':
        added[i] = rows[w['start']]
    elif w['start'] in rows:
        prior = rows[w['start']]
        assert all(prior[k] == w[k] for k in ('end', 'id', 'target_body_sha256'))
        if w['start'] != SHORT:
            w['prior_candidate'] = prior.get('prior_candidate', prior)
closed = {w['start'] for s in doc['shards'] if s != str(shard) for w in json.loads((ROOT/s).read_bytes())['windows'] if w['target'] == 'node115'}
fp['windows'].extend(w for w in added if w['start'] not in closed)
doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
for path, data in [(ROOT/shard, fp), (index, doc)]:
    path.write_text(json.dumps(data, separators=(',', ':'))+'\n', encoding="utf-8")
