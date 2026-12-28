"""Use the repository's prefix and overlap checks and file both rows with rust-alloc."""
import json
import sys
from census import HERE, ROOT, BULK, OUTER, WINDOW_PREFIX, need

sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import register


if __name__ == '__main__':
    index = ROOT/'research/byte-windows.json'
    shard = ROOT/'research/byte-windows/dep-rust-alloc-02.json'
    need(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'missing shard')
    register(HERE)
    registry = json.loads(index.read_bytes())
    rows = [r for r in registry['windows'] if r['id'].startswith(WINDOW_PREFIX)]
    need([r['start'] for r in rows] == [OUTER, BULK] and
         all(r['dependency'] == 'rust-alloc' for r in rows), 'unexpected delta')
    doc = json.loads(shard.read_bytes())
    doc['windows'].extend(rows)
    registry['windows'] = [r for r in registry['windows'] if not r['id'].startswith(WINDOW_PREFIX)]
    for path, data in [(shard, doc), (index, registry)]:
        path.write_text(json.dumps(data, separators=(',', ':')) + '\n', encoding="utf-8")
