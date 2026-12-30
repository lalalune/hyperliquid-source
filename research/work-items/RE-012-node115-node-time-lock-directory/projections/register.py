"""Route the census delta to the existing alloc shard as in RE-008-staking-proposal-bulk."""
import json
import sys
from pathlib import Path
from runpy import run_path

packet = run_path(str(Path(__file__).with_name("census.py")))
HERE, ROOT = packet["HERE"], packet["ROOT"]
WINDOW_PREFIX, PROJECT, require = packet["WINDOW_PREFIX"], packet["PROJECT"], packet["require"]

sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register

if __name__ == '__main__':
    index = ROOT / 'research/byte-windows.json'
    shard = ROOT / 'research/byte-windows/dep-rust-alloc-02.json'
    require(str(shard.relative_to(ROOT)) in json.loads(index.read_bytes())['shards'], 'alloc shard')
    register(HERE)
    registry, data = [json.loads(p.read_bytes()) for p in (index, shard)]
    rows = [w for w in registry['windows'] if w['id'].startswith(WINDOW_PREFIX)]
    require([w['start'] for w in rows] == list(PROJECT)
            and all(w['dependency'] == 'rust-alloc' for w in rows), 'delta')
    data['windows'].extend(rows)
    registry['windows'] = [w for w in registry['windows'] if w not in rows]
    for path, doc in [(shard, data), (index, registry)]:
        path.write_text(json.dumps(doc, separators=(',', ':'), ensure_ascii=False) + '\n', encoding="utf-8")
