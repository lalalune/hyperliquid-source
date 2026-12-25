"""Replace the two existing HSE records at their original registry locations."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'bodies.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
assert pins[code] == doc['bodies_sha256'] and doc['held']['helper']['extent_mismatch']
assert [r['start'] for r in doc['records']] == [0x14e2080, 0x16f2b70]
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    wave, key = [('wave3', 'hse3'), ('census', 'hse')][i]
    assert old['id'] == f'node115-i3929-{key}-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['evidence'].endswith(f'/RE-002-i3929-harness-same-extent-{wave}/census.json')
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert r['relocation_qualified'] and r['helper']['relocation_qualified']
    label = ['chan::Tx::send', 'UnboundedSender drop'][i]
    row = dict(old, source=dict(path=code, encoding='binary', offset=r['source_offset'], length=end-a,
               body_sha256=r['source_body_sha256']), evidence=record,
               label=f'Tokio 1.53.1 MPSC {label} for Hyper 0.14.16 request envelope',
               boundary_basis='Full FDE and ThinLTO STT_FUNC, matching CFI and LSDA, two callers and cleanup.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-tokio-hyper-envelope'
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items()) and all(r in reg['windows'] for r in rows)
    print('Verified two MPSC replacements')
