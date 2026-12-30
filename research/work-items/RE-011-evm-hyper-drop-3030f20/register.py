"""Use the repository registrar and route only these three rows to existing shards."""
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
    assert len(rows) == 3 and all(w['component'] == 'evm' for w in rows)
    for dependency, name in [('rust-core', 'dep-rust-core-02'), ('vendored-crates', 'dep-vendored-crates-06')]:
        part = [w for w in rows if w.get('dependency') == dependency]
        path = 'research/byte-windows/' + name + '.json'
        assert path in doc['shards']
        shard = ROOT / path
        obj = json.loads(shard.read_bytes())
        obj['windows'].extend(part)
        style = dict(indent=2) if shard.read_bytes().startswith(b'{\n') else dict(separators=(',', ':'))
        shard.write_text(json.dumps(obj, **style) + '\n', encoding="utf-8")
    doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
    index.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
