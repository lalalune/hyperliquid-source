"""Use the census registrar and route new windows by ownership."""
import json
import sys
from pathlib import Path

from census import HERE, WINDOW_PREFIX, FIELDS, build_delta, digest as sha
sys.path.insert(0, 'tools')
from register_census_delta import register

index = Path('research/byte-windows.json')
shards = {
    'rust-core': Path('research/byte-windows/dep-rust-core-02.json'),
    None: Path('research/byte-windows/fp-foundation.json'),
    'rust-alloc': Path('research/byte-windows/dep-rust-alloc-02.json'),
}
data = (HERE / 'census.json').read_bytes()
delta = build_delta(json.loads(data)['records'], sha((HERE / 'bodies.bin').read_bytes()), sha(data))
if not ([w['start'] for w in delta['windows']] == list(FIELDS)):
    raise AssertionError()
if not ([w.get('dependency') for w in delta['windows']] == [None, 'rust-alloc', 'rust-core']):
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
print('Foundation builder, rust-alloc dedup, rust-core ring cleanup and both evidence hashes verified')
