"""Replace the HSE candidates in their existing registry locations."""
from pathlib import Path
import json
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
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-census/census.json')
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert r['relocation_qualified'] and not r['control']['relocation_qualified']
    assert old['source']['body_sha256'] == doc['prior']['source_body_sha256']
    assert a == 0x2ccd860 and pins[code] == r['source_body_sha256']
    row = dict(old, source_kind='Rust ThinLTO Hyper fork probe', source=dict(path=code, encoding='binary', offset=r['source_offset'],
               length=end-a, body_sha256=r['source_body_sha256']), evidence=record,
               label='Hyper 0.14.16 client dispatch channel with three matching cleanup paths',
               boundary_basis='Complete .text FDE, matching CFI and any LSDA bytes, full ThinLTO STT_FUNC. All three cleanup calls compared.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
assert len(rows) == 1
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified channel replacement')
