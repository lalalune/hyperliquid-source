"""Register only the 2,827-byte poll in the shard containing its TLS callee."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'poll.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
r, = doc['records']
a, end = r['start'], r['end']
assert (a, end) == (0x15d09e0, 0x15d14eb) and r['relocation_qualified']
assert not doc['control']['relocation_qualified'] and pins[code] == r['source_body_sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
owner = json.loads(Path(shard).read_bytes())['windows']
assert any(w['start'] == 0x15d1650 and w['dependency'] == 'vendored-crates' for w in owner)
row = dict(id='node115-tls-connector-poll-15d09e0', component='foundation', dependency='vendored-crates',
           target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
           label='hyper-tls 0.5.0 connector future with ALPN error gated in native-tls 0.2.18 probe',
           source_kind='Rust ThinLTO hyper-tls 0.5.0', evidence=record,
           source=dict(path=code, encoding='binary', offset=0, length=end-a, body_sha256=pins[code]),
           boundary_basis='Complete .text FDE and STT_FUNC with matching CFI and LSDA bytes. Poll slot 0x6400f98.',
           relocations=dict(path=record, pointer=['records', 0, 'relocations']))
existing = [x for x in reg['windows'] if x['target']=='node115' and x['start'] < end and a < x['end']]
assert existing in ([], [row])
if sys.argv[1:] == ['--apply']:
    upsert_windows([row], shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert existing == [row] and row in owner
    print('Verified normal poll 0x15d09e0')
