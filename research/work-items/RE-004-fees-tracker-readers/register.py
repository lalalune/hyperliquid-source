"""Register the packet's windows: the derived visitor first-party, the serde_json body in the dependency shard."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from census import ROOT, WINDOW_PREFIX  # noqa: E402

sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register  # noqa: E402

SHARDS = {None: 'research/byte-windows/fp-fees.json', 'vendored-crates': 'research/byte-windows/dep-vendored-crates-06.json'}
index = ROOT / 'research/byte-windows.json'
register(HERE)
doc = json.loads(index.read_bytes())
mine = [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
for dependency, name in SHARDS.items():
    shard = ROOT / name
    fp = json.loads(shard.read_bytes())
    fp['windows'] += [w for w in mine if w.get('dependency') == dependency]
    shard.write_text(json.dumps(fp, separators=(',', ':')) + '\n', encoding="utf-8")
index.write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
