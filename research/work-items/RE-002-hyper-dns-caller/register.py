"""Register the single HttpConnector::call future, never its helpers or control builds."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record = str(p/'records.json')
code = str(p/'bodies.bin')
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
pins = {s:digest(Path(s).read_bytes()) for s in (record, code)}
shard = 'research/byte-windows/dep-vendored-crates-01.json'
owner = json.loads(Path(shard).read_bytes())['windows']
assert {0x2e7d9e0, 0x16d7df0} <= {w['start'] for w in owner if w.get('dependency') == 'vendored-crates'}
r = doc['records'][0]
a, end = 0x17457f0, 0x17480df
assert r['mode'] == 'set' and r['units'] == 3 and r['relocation_qualified']
assert (r['frame']['start'], r['frame']['end'], r['source_offset']) == (a,end,0)
assert digest(Path(code).read_bytes()[:end-a]) == r['source_body_sha256']
row = dict(id='node115-hyper-dns-caller-17457f0', component='foundation', dependency='vendored-crates',
           target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
           label='Hyper 0.14.16 fork HttpConnector::call future with displayed URI override',
           source_kind='Rust 1.95.0 ThinLTO Hyper 0.14.16 with URL override', evidence=record,
           source=dict(path=code, encoding='binary', offset=0, length=end-a, body_sha256=r['source_body_sha256']),
           boundary_basis='Complete FDE and object STT_FUNC, CFI, LSDA and vtable slot 0x640e920.',
           relocations=dict(path=record, pointer=['records', 0, 'relocations']))
existing = [w for w in reg['windows'] if w['target'] == 'node115' and w['start'] < end and w['end'] > a]
assert existing in ([], [row])
if sys.argv[1:] == ['--apply']:
    upsert_windows([row], shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert row in owner and existing == [row]
    print('Verified 0x17457f0..0x17480df')
