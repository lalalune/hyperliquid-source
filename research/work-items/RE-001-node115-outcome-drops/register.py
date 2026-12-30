"""Use register_census_delta's overlap validation, then route to existing owner shards."""
import json
from pathlib import Path
import sys
from census import HERE, ROOT, D, OWNERS, WINDOW_PREFIX, build_delta, register, sha

# Extents that origin/main registered from another packet first; no second candidate is added.
SUPERSEDED = {0x302fa40, 0x3d11ee0, 0x3f42440}
if not __debug__ or sys.argv[1:] not in ([], ['--register']):
    raise SystemExit('usage: python3 -B register.py [--register]')
assert HERE == ROOT/D
data = (HERE/'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE/'bodies.bin').read_bytes()), sha(data))
index = ROOT/'research/byte-windows.json'
if sys.argv[1:]:
    register(HERE)
reg = json.loads(index.read_bytes())
assert delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()
if sys.argv[1:]:
    assert reg['windows'][-len(delta["windows"]):] == delta['windows']
    del reg['windows'][-len(delta["windows"]):]
    index.write_text(json.dumps(reg,separators=(',',':'))+'\n', encoding="utf-8")
for owner, stem in OWNERS.items():
    path = f'research/byte-windows/{stem}.json'
    assert path in reg['shards']
    shard = json.loads(Path(path).read_bytes())
    subset = [row for row in delta['windows'] if row['dependency'] == owner and row['start'] not in SUPERSEDED]
    if sys.argv[1:]:
        shard['windows'].extend(subset)
        Path(path).write_text(json.dumps(shard,separators=(',',':'))+'\n', encoding="utf-8")
    assert [r for r in shard['windows'] if r['id'].startswith(WINDOW_PREFIX)] == subset
    print(path, len(subset))
