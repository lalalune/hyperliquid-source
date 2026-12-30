"""Check, or with --register write, this packet's rows in their own registry shard."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = Path.cwd()
sys.path[:0] = [str(HERE), str(ROOT / 'tools')]
from census import WINDOW_PREFIX, build_delta
from register_census_delta import register, sha

assert __debug__ and sys.argv[1:] in ([], ['--register'])
SHARD = f'research/byte-windows/dep-{WINDOW_PREFIX.rstrip("-").removeprefix("node115-")}.json'
index = ROOT / 'research/byte-windows.json'
data = (HERE / 'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE / 'bodies.bin').read_bytes()), sha(data))
if sys.argv[1:]:
    # The shared writer checks overlaps and pins evidence. The rows then move to the shard.
    reg = json.loads(index.read_bytes())
    reg['shards'] = [s for s in reg['shards'] if s != SHARD]
    index.write_text(json.dumps(reg, separators=(',', ':')) + '\n', encoding="utf-8")
    register(HERE)
    reg = json.loads(index.read_bytes())
    reg['windows'] = [w for w in reg['windows'] if not w['id'].startswith(WINDOW_PREFIX)]
    reg['shards'] = [*reg['shards'], SHARD]
    (ROOT / SHARD).write_text(json.dumps({'schema_version': 1, 'windows': delta['windows']}, separators=(',', ':')) + '\n', encoding="utf-8")
    index.write_text(json.dumps(reg, separators=(',', ':')) + '\n', encoding="utf-8")
reg = json.loads(index.read_bytes())
assert SHARD in reg['shards'] and delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()
assert json.loads((ROOT / SHARD).read_bytes())['windows'] == delta['windows']
print(SHARD, len(delta['windows']), 'windows', sum(w['end'] - w['start'] for w in delta['windows']), 'bytes')
