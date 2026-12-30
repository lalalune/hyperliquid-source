'''Register this packet's windows in the abci-p01 shard (or check them with no argument).'''
import json
import sys
from census import HERE, ROOT, WINDOW_PREFIX, build_delta, sha, require

index = ROOT / 'research/byte-windows.json'
shard = ROOT / 'research/byte-windows/abci-p01.json'
data = (HERE / 'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha(data))
require(sys.argv[1:] in ([], ['--register']), 'usage: register.py [--register]')
if sys.argv[1:]:
    reg = json.loads(index.read_bytes())
    owner = json.loads(shard.read_bytes())
    owner['windows'] = [w for w in owner['windows'] if not w['id'].startswith(WINDOW_PREFIX)] + delta['windows']
    reg['evidence_sha256'].update(delta['evidence_sha256'])
    for path, payload in ((index, reg), (shard, owner)):
        path.write_text(json.dumps(payload, separators=(',', ':')) + chr(10), encoding="utf-8")
reg = json.loads(index.read_bytes())
require(shard.relative_to(ROOT).as_posix() in reg['shards'], 'shard')
require(delta['evidence_sha256'].items() <= reg['evidence_sha256'].items(), 'pins')
rows = [w for w in json.loads(shard.read_bytes())['windows'] if w['id'].startswith(WINDOW_PREFIX)]
require(sorted(rows, key=lambda w: w['start']) == sorted(delta['windows'], key=lambda w: w['start']), 'rows')
print(len(rows), 'windows', sum(w['end'] - w['start'] for w in rows), 'bytes')
