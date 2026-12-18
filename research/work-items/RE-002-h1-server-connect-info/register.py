"""Replace the HSE candidates in their existing registry locations."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'bodies.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
rows = []
for i, r in enumerate(doc['records'][:1]):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-census/census.json')
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert r['relocation_qualified'] and not doc['prior']['relocation_qualified']
    assert old['source']['body_sha256'] == doc['prior']['source_body_sha256']
    assert a == 0x2a6b880 and digest(Path(code).read_bytes()[:959]) == r['source_body_sha256']
    row = dict(old, source_kind='Rust ThinLTO Hyper 0.14.29', source=dict(path=code, encoding='binary', offset=r['source_offset'],
               length=end-a, body_sha256=r['source_body_sha256']), evidence=record,
               label='Hyper Server::recv_msg with Axum SocketAddr connection info',
               boundary_basis='Complete .text FDE, matching CFI and any LSDA bytes, full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
assert len(rows) == 1
r = doc['records'][1]
a, end = r['start'], r['end']
assert (a, end) == (0x2e2fba0, 0x2e2ff0e) and r['relocation_qualified']
assert digest(Path(code).read_bytes()[959:]) == r['source_body_sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
assert any(w['start'] == 0x2e2f9a0 and w['dependency'] == 'vendored-crates'
           for w in json.loads(Path(shard).read_bytes())['windows'])
call = dict(id='node115-hyper-service-2e2fba0', component='foundation', dependency='vendored-crates',
            target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
            label='Hyper HttpService::call with Axum SocketAddr connection info',
            source_kind='Rust ThinLTO Hyper 0.14.29', evidence=record,
            source=dict(path=code, encoding='binary', offset=959, length=end-a,
                        body_sha256=r['source_body_sha256']),
            boundary_basis='Complete .text FDE, STT_FUNC, CFI and LSDA. Calls from 0x2a68944 and 0x2a6bae1.',
            relocations=dict(path=record, pointer=['records', 1, 'relocations']))
existing = [x for x in reg['windows'] if x['target']=='node115' and x['start'] < end and a < x['end']]
assert existing in ([], [call])
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
    upsert_windows([call], shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    assert existing == [call] and call in json.loads(Path(shard).read_bytes())['windows']
    print('Verified server replacement and service registration')
