"""Replace only the inline #3929 same-extent get_host_port candidate."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
evidence, binary = [str(here / n) for n in ('records.json', 'body.bin')]
pins = {p: digest(Path(p).read_bytes()) for p in (evidence, binary)}
doc = json.loads(Path(evidence).read_bytes())
registry = load()
assert registry['targets']['node115']['sha256'] == doc['target_sha256']
a, end = doc['frame']['start'], doc['frame']['end']
current, = [w for w in registry['windows'] if w['target'] == 'node115' and w['start'] < end and w['end'] > a]
old = current.get('prior_candidate', current)
assert old['id'] == 'node115-i3929-hse-2e7d610' and old['dependency'] == 'vendored-crates'
assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-census/census.json')
assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, doc['target_body_sha256'])
for v in doc['builds'].values():
    assert v['plain']['source_body_sha256'] == old['source']['body_sha256']
    assert v['tail']['relocation_qualified'] and v['tail']['source_body_sha256'] == pins[binary]
row = dict(old, label='hyper::client::connect::http::get_host_port with inferred URL map in Config',
           source_kind='rustc 1.95.0 ThinLTO Hyper 0.14.16 with inferred Config field',
           boundary_basis='Complete #115 .text FDE with matching CFI and complete unlinked STT_FUNC',
           source=dict(path=binary, encoding='binary', offset=0, length=end-a, body_sha256=pins[binary]),
           evidence=evidence, prior_candidate=old,
           relocations=dict(path=evidence, pointer=['builds', '0.14.16', 'tail', 'relocations']))
assert current in (old, row)
if sys.argv[1:] == ['--apply']:
    replace_windows([row], evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(registry['evidence_sha256'][p] == sha for p, sha in pins.items())
    print('Verified one replacement at', hex(a))
