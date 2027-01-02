"""Register this packet's windows, then keep them in the dependency shard. Usage: register.py"""
import json
import sys

from census import PACKET, ROOT, SHARD, WINDOW_PREFIX, WINDOWS

sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register  # noqa: E402

index, shard = ROOT / 'research/byte-windows.json', ROOT / 'research/byte-windows' / SHARD
pretty = index.read_bytes().startswith(b'{\n')
register(ROOT / PACKET)
registry, doc = json.loads(index.read_bytes()), json.loads(shard.read_bytes())
if not (str(shard.relative_to(ROOT)) in registry['shards']):
    raise AssertionError()
rows = [r for r in registry['windows'] if r['id'].startswith(WINDOW_PREFIX)]
doc['windows'] = [r for r in doc['windows'] if not r['id'].startswith(WINDOW_PREFIX)] + rows
registry['windows'] = [r for r in registry['windows'] if not r['id'].startswith(WINDOW_PREFIX)]
if rows:
    if not ([r['start'] for r in rows] == list(WINDOWS)):
        raise AssertionError()
    for path, contents in ((shard, doc), (index, registry)):
        style = {'indent': 2} if path == index and pretty else {'separators': (',', ':')}
        path.write_text(json.dumps(contents, **style) + '\n')
print(len(rows), 'windows in', SHARD)
