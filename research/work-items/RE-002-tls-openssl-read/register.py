"""Replace the HSE candidates in their existing registry locations."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'ssl73.bin')]
split = str(p / 'split.bin')
inner = str(p / 'inner.bin')
pins = {s: digest(Path(s).read_bytes()) for s in (record, code, split, inner)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    wave = a != 0x1725b10
    tag = 'hse2' if wave else 'hse'
    packet = 'wave2' if wave else 'census'
    assert old['evidence'].endswith(f'/RE-002-i3929-harness-same-extent-{packet}/census.json')
    assert old['id'] == f'node115-i3929-{tag}-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert r['relocation_qualified']
    if a == 0x14cdcf0:
        assert i == 3 and doc['controls']['v14']['records'][0]['source_length'] == 932
    elif a == 0x15d1880:
        assert i == 1 and doc['held']['source_body_sha256'] == r['source_body_sha256']
        assert doc['split']['helpers']['0x15dd590']['extent_mismatch']
    else:
        assert doc['controls']['v18']['records'][i]['extent_mismatch']
    label = {0x14cdcf0: 'openssl 0.10.73 SslStream::read_uninit, 14 root CGUs',
             0x16d5070: 'openssl 0.10.73 SslStream::read_uninit',
             0x15d1880: 'native-tls 0.2.14 imp::TlsStream::shutdown, 3 root CGUs',
             0x1725b10: 'native-tls 0.2.14 MidHandshakeTlsStream::handshake'}[a]
    row = dict(old, source=dict(path=[code, inner, code, split][i], encoding='binary', offset=r['source_offset'],
               length=end-a, body_sha256=r['source_body_sha256']), evidence=record,
               label=label,
               boundary_basis='Complete FDE, matching CFI without LSDA, direct caller and full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
assert len(rows) == 4
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified four TLS replacements')
