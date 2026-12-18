"""Register the two MSM methods beside the existing REVM addition methods."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'bodies.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
owner = json.loads(Path(shard).read_bytes())['windows']
assert len(doc['records']) == 2
rows = []
for i, r in enumerate(doc['records']):
    a, end, offset = r['start'], r['end'], r['source_offset']
    assert (a, end) == [(0x5c1b980, 0x5c1c1f9), (0x5c1c5d0, 0x5c1ce93)][i]
    assert r['relocation_qualified'] and doc['controls']['36.0.3/1.9.2/15'][i]['extent_mismatch']
    assert digest(Path(code).read_bytes()[offset:offset+end-a]) == r['source_body_sha256']
    prior, = [w for w in owner if w['start'] == [0x5c1b5e0, 0x5c1c200][i]]
    assert prior['dependency'] == 'vendored-crates' and prior['component'] == 'foundation'
    row = dict(id=f'node115-revm-msm-{a:x}', component='foundation', dependency='vendored-crates',
               target='node115', start=a, end=end, target_body_sha256=r['target_body_sha256'],
               label=f'revm-precompile 36.0.3 Crypto::bls12_381_g{i+1}_msm (zeroize 1.8.2 probe)',
               source_kind='Rust ThinLTO revm-precompile 36.0.3', evidence=record,
               source=dict(path=code, encoding='binary', offset=offset, length=end-a,
                           body_sha256=r['source_body_sha256']),
               boundary_basis='Complete FDE and STT_FUNC with matching CFI and LSDA bytes. Crypto slot '+r['vtable_slot'],
               relocations=dict(path=record, pointer=['records', i, 'relocations']))
    existing = [x for x in reg['windows'] if x['target']=='node115' and x['start'] < end and a < x['end']]
    assert existing in ([], [row])
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    upsert_windows(rows, shard=shard, evidence=pins)
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert all(row in reg['windows'] and row in owner for row in rows)
    print('Verified both MSM records and evidence pins')
