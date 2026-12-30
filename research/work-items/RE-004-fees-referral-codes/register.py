"""Register only the selected code_to_referrer writer in the fees vendored dependency shard."""
import json
from pathlib import Path
import sys

import runpy
packet = runpy.run_path(str(Path(__file__).with_name('census.py')))
HERE, ROOT, WINDOW_PREFIX, LABELS = (packet[k] for k in ('HERE', 'ROOT', 'WINDOW_PREFIX', 'LABELS'))
sys.path.insert(0, str(ROOT/'tools'))
from register_census_delta import register

index = ROOT/'research/byte-windows.json'
shard = Path('research/byte-windows/dep-vendored-crates-06.json')
assert str(shard) in json.loads(index.read_bytes())['shards']
register(HERE)
doc = json.loads(index.read_bytes())
fp = json.loads((ROOT/shard).read_bytes())
added = [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
assert [w['start'] for w in added] == list(LABELS)
assert all(w['component'] == 'fees' and w['dependency'] == 'vendored-crates' for w in added)
fp['windows'].extend(added)
doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
for path, data in [(ROOT/shard, fp), (index, doc)]:
    path.write_text(json.dumps(data, separators=(',', ':'))+'\n', encoding="utf-8")
