"""Use register_census_delta's overlap validation, then route to existing owner shards."""
import json
from pathlib import Path
import sys
from census import HERE, ROOT, D, OWNERS, WINDOW_PREFIX, build_delta, register, sha

# Extents that origin/main registered from another packet first; no second candidate is added.
SUPERSEDED = {0x302fa40, 0x3d11ee0, 0x3f42440}
if not __debug__ or sys.argv[1:] not in ([], ['--register']):
    raise SystemExit('usage: python3 -B register.py [--register]')
if not (HERE == ROOT/D):
    raise AssertionError()
data = (HERE/'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE/'bodies.bin').read_bytes()), sha(data))
index = ROOT/'research/byte-windows.json'
if sys.argv[1:]:
    register(HERE)
reg = json.loads(index.read_bytes())
if not (delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()):
    raise AssertionError()
if sys.argv[1:]:
    if not (reg['windows'][-len(delta["windows"]):] == delta['windows']):
        raise AssertionError()
    del reg['windows'][-len(delta["windows"]):]
    index.write_text(json.dumps(reg,separators=(',',':'))+'\n')
for owner, stem in OWNERS.items():
    path = f'research/byte-windows/{stem}.json'
    if not (path in reg['shards']):
        raise AssertionError()
    shard = json.loads(Path(path).read_bytes())
    subset = [row for row in delta['windows'] if row['dependency'] == owner and row['start'] not in SUPERSEDED]
    if sys.argv[1:]:
        shard['windows'].extend(subset)
        Path(path).write_text(json.dumps(shard,separators=(',',':'))+'\n')
    if not ([r for r in shard['windows'] if r['id'].startswith(WINDOW_PREFIX)] == subset):
        raise AssertionError()
    print(path, len(subset))
