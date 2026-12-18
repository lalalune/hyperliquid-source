"""Register two distinct TLS call bodies alongside the error polls. Hold the 882-byte twin."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(p / name) for name in ('records.json', 'override.bin'))
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
owner = json.loads(Path(shard).read_bytes())['windows']
assert {0x16e4b40, 0x2a35030} <= {w['start'] for w in owner if w.get('dependency') == 'vendored-crates'}
rows = []
for i, (a, end) in enumerate(((0x16d7df0, 0x16d82b7), (0x294f1a0, 0x294f512))):
    r = doc['records'][i]
    assert (r['start'], r['end']) == (a, end)
    assert r['mode'] == 'override' and r['relocation_qualified']
    offset = r['source_offset']
    assert digest(Path(code).read_bytes()[offset:offset+end-a]) == r['source_body_sha256']
    row = dict(id=f'node115-tls-override-call-{a:x}', component='foundation', dependency='vendored-crates',
               target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
               label='hyper-tls 0.5.0 HttpsConnector::call with Hyper 0.14.16 address override probe',
               source_kind='Rust 1.95.0 ThinLTO hyper-tls 0.5.0', evidence=record,
               source=dict(path=code, encoding='binary', offset=offset, length=end-a,
                           body_sha256=r['source_body_sha256']),
               boundary_basis=f"Complete .text FDE, STT_FUNC, CFI and LSDA. Direct call at {r['xref']['site']:#x}.",
               relocations=dict(path=record, pointer=['records', i, 'relocations']))
    existing = [x for x in reg['windows'] if x['target'] == 'node115' and x['start'] < end and a < x['end']]
    assert existing in ([], [row])
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    upsert_windows(rows, shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert all(r in owner and r in reg['windows'] for r in rows)
    print('Verified both HttpsConnector callers')
