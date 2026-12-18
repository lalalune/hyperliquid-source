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
lookup, = [w for w in reg['windows'] if w['id'] == 'node115-i3929-dw4-295f490']
assert lookup['source']['body_sha256'] == doc['lookup']['source_body_sha256']
assert lookup['target_body_sha256'] == doc['lookup']['target_body_sha256']
assert (lookup['start'], lookup['end']) == (0x295f490, 0x295f490+499)
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    wave, suffix = ('wave2', '2')
    assert old['evidence'].endswith(f'/RE-002-i3929-harness-same-extent-{wave}/census.json')
    assert old['id'] == f'node115-i3929-hse{suffix}-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert r['relocation_qualified'] and any(not c['relocation_qualified'] for c in r['controls'].values())
    offset = r['source_offset']
    assert digest(Path(code).read_bytes()[offset:offset+end-a]) == r['source_body_sha256']
    row = dict(old, source=dict(path=code, encoding='binary', offset=r['source_offset'],
               length=end-a, body_sha256=r['source_body_sha256']), evidence=record,
               label='REVM 41.0.0 '+r['role']+' (borrowed database, one root CGU)',
               boundary_basis='Complete .text FDE, full ThinLTO STT_FUNC, matching CFI, no LSDA.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
assert {r['start'] for r in rows} == {0x2994410}
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified TLOAD replacement')
