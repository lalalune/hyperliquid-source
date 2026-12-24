"""Register this packet's window with the standard census tool, then move it to the foundation-p03 shard."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(HERE))
from census import WINDOW_PREFIX  
from register_census_delta import register  

index = ROOT / 'research/byte-windows.json'
shard = ROOT / 'research/byte-windows/foundation-p03.json'
pretty = index.read_bytes().startswith(b'{\n')
register(HERE)
registry = json.loads(index.read_bytes())
assert str(shard.relative_to(ROOT)) in registry['shards']
rows = [r for r in registry['windows'] if r['id'].startswith(WINDOW_PREFIX)]
assert len(rows) == 1 and rows[0]['component'] == 'foundation'
doc = json.loads(shard.read_bytes())
doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)] + rows
registry['windows'] = [r for r in registry['windows'] if not r['id'].startswith(WINDOW_PREFIX)]
for path, contents in [(shard, doc), (index, registry)]:
    style = {'indent': 2} if path == index and pretty else {'separators': (',', ':')}
    if path == shard:
        style = {'indent': 1}
    path.write_text(json.dumps(contents, **style) + '\n')
