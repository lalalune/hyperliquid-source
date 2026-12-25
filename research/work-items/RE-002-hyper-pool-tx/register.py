"""Replace only the two vendored HSE2 partials, retaining each original."""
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
blob = Path(code).read_bytes()
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
names = {
    0x2311d60: 'PoolTx<Body> drop with sender cleanup at 0x2306a70',
    0x24b6150: 'PoolTx<Body> drop with sender cleanup at 0x24b1490',
}
assert [r['start'] for r in doc['records']] == list(names)
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target'] == 'node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse2-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-wave2/census.json')
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    pos = r['source_offset']
    assert digest(blob[pos:pos+end-a]) == r['source_body_sha256']
    assert r['relocation_qualified'] and not r['prior']['relocation_qualified']
    assert all(h['relocation_qualified'] for h in doc['helpers'])
    row = dict(old, source=dict(path=code, encoding='binary', offset=pos, length=end-a,
                               body_sha256=r['source_body_sha256']),
               evidence=record, label='Hyper 0.14.16 ' + names[a],
               boundary_basis='Full FDE, matching CFI and LSDA, caller or table references and full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-hyper-pool-tx'
    replace_windows(rows, evidence=pins)
elif sys.argv[1:] == ['--dry-run']:
    print('Validated two replacements')
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified', [hex(a) for a in names])
