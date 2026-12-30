"""Register the packet's windows in the first-party fees shard."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from census import ROOT, WINDOW_PREFIX  # noqa: E402

sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register  # noqa: E402

index, shard = ROOT / 'research/byte-windows.json', ROOT / 'research/byte-windows/fp-fees.json'
register(HERE)
doc, fp = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
fp['windows'] += [w for w in doc['windows'] if w['id'].startswith(WINDOW_PREFIX)]
doc['windows'] = [w for w in doc['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
for path, data in ((shard, fp), (index, doc)):
    path.write_text(json.dumps(data, separators=(',', ':')) + '\n', encoding="utf-8")
