"""Register through the repository census tool and route to fp-foundation."""
import json
import sys
from pathlib import Path

from census import HERE, TARGETS, WINDOW_PREFIX, build_delta, sha
sys.path.insert(0, 'tools')
from register_census_delta import register

index = Path('research/byte-windows.json')
shard = Path('research/byte-windows/fp-foundation.json')
data = (HERE / 'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE / 'bodies.bin').read_bytes()), sha(data))
if not ([w['start'] for w in delta['windows']] == list(TARGETS)):
    raise AssertionError()


def ours(row):
    return row['id'].startswith(WINDOW_PREFIX)


if '--write' in sys.argv:
    register(HERE.resolve())
    reg = json.loads(index.read_bytes())
    added = [w for w in reg['windows'] if ours(w)]
    if not (added == delta['windows'] and str(shard) in reg['shards']):
        raise AssertionError()
    doc = json.loads(shard.read_bytes())
    doc['windows'].extend(added)
    shard.write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    reg['windows'] = [w for w in reg['windows'] if not ours(w)]
    index.write_text(json.dumps(reg, separators=(',', ':')) + '\n')

reg = json.loads(index.read_bytes())
if not (not any(ours(w) for w in reg['windows']) and str(shard) in reg['shards']):
    raise AssertionError()
if not ([w for w in json.loads(shard.read_bytes())['windows'] if ours(w)] == delta['windows']):
    raise AssertionError()
if not (delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()):
    raise AssertionError()
print('Four foundation insertions and both evidence hashes verified')
