"""Use the census registrar and route new windows by ownership."""
import json
import sys
from pathlib import Path

from census import HERE, WINDOW_PREFIX, TARGETS, build_delta, sha
sys.path.insert(0, 'tools')
from register_census_delta import register

index = Path('research/byte-windows.json')
shards = {
    None: Path('research/byte-windows/fp-foundation.json'),
}
data = (HERE / 'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE / 'bodies.bin').read_bytes()), sha(data))
if not ([w['start'] for w in delta['windows']] == list(TARGETS)[:-1]):
    raise AssertionError()
if not ([w.get('dependency') for w in delta['windows']] == [None] * 4):
    raise AssertionError()


def ours(row):
    return row['id'].startswith(WINDOW_PREFIX)


if '--write' in sys.argv:
    register(HERE.resolve())
    reg = json.loads(index.read_bytes())
    added = [w for w in reg['windows'] if ours(w)]
    if not (added == delta['windows']):
        raise AssertionError()
    for dep, path in shards.items():
        if not (str(path) in reg['shards']):
            raise AssertionError()
        doc = json.loads(path.read_bytes())
        doc['windows'].extend(w for w in added if w.get('dependency') == dep)
        path.write_text(json.dumps(doc, separators=(',', ':')) + '\n')
    reg['windows'] = [w for w in reg['windows'] if not ours(w)]
    index.write_text(json.dumps(reg, separators=(',', ':')) + '\n')

reg = json.loads(index.read_bytes())
peer, = [w for w in reg['windows'] if w['start'] == 0x4558a10]
if not (peer['dependency'] == 'rust-alloc'):
    raise AssertionError()
if not (peer['source']['body_sha256'] == json.loads(data)['records'][-1]['source_body_sha256']):
    raise AssertionError()
if not (not any(ours(w) for w in reg['windows'])):
    raise AssertionError()
for dep, path in shards.items():
    if not (str(path) in reg['shards']):
        raise AssertionError()
    expected = [w for w in delta['windows'] if w.get('dependency') == dep]
    if not ([w for w in json.loads(path.read_bytes())['windows'] if ours(w)] == expected):
        raise AssertionError()
if not (delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()):
    raise AssertionError()
print('Four foundation removals and both evidence hashes verified')
