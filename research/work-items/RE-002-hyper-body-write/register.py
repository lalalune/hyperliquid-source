"""Retain the original failed candidate for the BodyWrite row."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(packet/f) for f in ('records.json', 'write.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
r, = doc['records']
a, end = r['start'], r['end']
assert a == 0x1741830
current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
old = current.get('prior_candidate', current)
assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-wave2/census.json')
assert old['id'] == 'node115-i3929-hse2-1741830' and old['dependency'] == 'vendored-crates'
assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
assert old['source']['body_sha256'] == r['control']['source_sha256']
assert r['relocation_qualified'] and not r['control']['relocation_qualified']
assert pins[code] == r['source_body_sha256']
row = dict(old, source=dict(path=code, encoding='binary', offset=0, length=end-a,
                            body_sha256=r['source_body_sha256']), evidence=record,
           source_kind='Rust ThinLTO Hyper fork probe',
           label='Hyper 0.14.16 new_body_write (h2 error, server enabled), relocation-qualified match',
           boundary_basis='Full .text FDE and ThinLTO STT_FUNC, matching CFI and LSDA bytes',
           prior_candidate=old, relocations=dict(path=record, pointer=['records', 0, 'relocations']))
assert current in (old, row)
if sys.argv[1:] == ['--apply']:
    replace_windows([row], evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified 0x1741830 and its prior candidate')
