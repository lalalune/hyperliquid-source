"""Register the constructor only. Verify the two existing roots against our full object hashes."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(p / name) for name in ('records.json', 'ordered.bin'))
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
owner = json.loads(Path(shard).read_bytes())['windows']
assert {0x2e866b0, 0x16d7df0} <= {w['start'] for w in owner if w.get('dependency') == 'vendored-crates'}
rows = []
for i, (a, end) in enumerate(((0x2e7c100, 0x2e7d609), (0x2e7d9e0, 0x2e7db4f), (0x2e7db50, 0x2e7e7ed))):
    r = doc['records'][i]
    assert (r['start'], r['end']) == (a, end)
    assert r['mode'] == 'addresses' and r['blob'] == 'ordered.bin' and r['relocation_qualified']
    offset = r['source_offset']
    assert digest(Path(code).read_bytes()[offset:offset+end-a]) == r['source_body_sha256']
    name = ('ConnectingTcp::new', 'ConnectingTcpRemote::new', 'connect')[i]
    row = dict(id=f'node115-hyper-override-socket-{a:x}', component='foundation', dependency='vendored-crates',
               target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
               label=f'Hyper 0.14.16 fork probe client::connect::http::{name}',
               source_kind='Rust 1.95.0 ThinLTO Hyper 0.14.16 with URL override', evidence=record,
               source=dict(path=code, encoding='binary', offset=offset, length=end-a,
                           body_sha256=r['source_body_sha256']),
               boundary_basis=f"Complete .text FDE, STT_FUNC, CFI and LSDA. Call at {r['incoming'][0]['site']:#x}.",
               relocations=dict(path=record, pointer=['records', i, 'relocations']))
    existing = [x for x in reg['windows'] if x['target'] == 'node115' and x['start'] < end and a < x['end']]
    if a != 0x2e7d9e0:
        other, = existing
        assert other['id'] == f'node115-hyper-read-{a:x}' and other['end'] == end
        assert other['source']['body_sha256'] == row['source']['body_sha256']
        assert other['target_body_sha256'] == row['target_body_sha256']
        continue
    assert existing in ([], [row])
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    upsert_windows(rows, shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert all(r in owner and r in reg['windows'] for r in rows)
    print('Verified three Hyper override functions')
