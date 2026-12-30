"""Register only the two new Rust standard library instances."""
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX

sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register

if __name__ == '__main__':
    register(HERE)
    index = ROOT / 'research/byte-windows.json'
    doc = json.loads(index.read_bytes())
    rows = [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    assert len(rows) == 2 and all(w['component'] == 'evm' and w['dependency'] == 'rust-core' for w in rows)
    path = 'research/byte-windows/dep-rust-core-02.json'
    assert path in doc['shards']
    shard = ROOT / path
    obj = json.loads(shard.read_bytes())
    obj['windows'].extend(rows)
    style = dict(separators=(',', ':'))
    shard.write_text(json.dumps(obj, **style) + '\n', encoding="utf-8")
    doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
