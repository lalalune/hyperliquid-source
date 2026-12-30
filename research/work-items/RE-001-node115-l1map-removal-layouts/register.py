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
assert [w['start'] for w in delta['windows']] == list(TARGETS)[:-1]
assert [w.get('dependency') for w in delta['windows']] == [None] * 4


def ours(row):
    return row['id'].startswith(WINDOW_PREFIX)


if '--write' in sys.argv:
    register(HERE.resolve())
    reg = json.loads(index.read_bytes())
    added = [w for w in reg['windows'] if ours(w)]
    assert added == delta['windows']
    for dep, path in shards.items():
        assert str(path) in reg['shards']
        doc = json.loads(path.read_bytes())
        doc['windows'].extend(w for w in added if w.get('dependency') == dep)
        path.write_text(json.dumps(doc, separators=(',', ':')) + '\n', encoding="utf-8")
    reg['windows'] = [w for w in reg['windows'] if not ours(w)]
    index.write_text(json.dumps(reg, separators=(',', ':')) + '\n', encoding="utf-8")

reg = json.loads(index.read_bytes())
peer, = [w for w in reg['windows'] if w['start'] == 0x4558a10]
assert peer['dependency'] == 'rust-alloc'
assert peer['source']['body_sha256'] == json.loads(data)['records'][-1]['source_body_sha256']
assert not any(ours(w) for w in reg['windows'])
for dep, path in shards.items():
    assert str(path) in reg['shards']
    expected = [w for w in delta['windows'] if w.get('dependency') == dep]
    assert [w for w in json.loads(path.read_bytes())['windows'] if ours(w)] == expected
assert delta['evidence_sha256'].items() <= reg['evidence_sha256'].items()
print('Four foundation removals and both evidence hashes verified')
