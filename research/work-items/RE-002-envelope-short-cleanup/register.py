"""Replace exactly the existing vendored HSE3 entry, retaining its earlier evidence."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'send.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
r, = doc['records']
a, end = r['start'], r['end']
assert (a, end) == (0x16f6460, 0x16f66ca)
current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
old = current.get('prior_candidate', current)
assert old['id'] == 'node115-i3929-hse3-16f6460' and old['dependency'] == 'vendored-crates'
assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-wave3/census.json')
assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
assert r['relocation_qualified'] and r['source_body_sha256'] == pins[code]
assert doc['helper']['start'] == 0x16f1eb0 and doc['helper']['relocation_qualified']
assert doc['rejected']['extent_mismatch'] and not doc['previous']['relocation_qualified']
row = dict(old, source=dict(path=code, encoding='binary', offset=0, length=end-a, body_sha256=pins[code]),
           evidence=record, label='Tokio 1.53.1 MPSC chan::Tx::send for Hyper 0.14.16, 101-byte cleanup',
           boundary_basis='Complete FDE, matching CFI and LSDA, two direct callers and full ThinLTO STT_FUNC.',
           prior_candidate=old, relocations=dict(path=record, pointer=['records', 0, 'relocations']))
assert current in (old, row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-envelope-short-cleanup'
    replace_windows([row], evidence=pins)
elif sys.argv[1:] == ['--dry-run']:
    print('Validated send replacement', hex(a))
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items()) and current == row
    print('Verified send replacement', hex(a))
