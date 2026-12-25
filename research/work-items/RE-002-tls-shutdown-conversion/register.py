"""Replace exactly the existing vendored HSE2 entry, retaining its earlier evidence."""
from pathlib import Path
import json
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = [str(p / f) for f in ('records.json', 'shutdown.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
r, = doc['records']
a, end = r['start'], r['end']
assert (a, end) == (0x17259c0, 0x1725b0f)
current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
old = current.get('prior_candidate', current)
assert old['id'] == 'node115-i3929-hse2-17259c0' and old['dependency'] == 'vendored-crates'
assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-wave2/census.json')
assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
assert r['relocation_qualified'] and r['source_body_sha256'] == pins[code]
assert doc['context']['relocation_qualified'] and all(h['relocation_qualified'] for h in doc['helpers'].values())
assert not doc['control']['helpers']['0x5d00970']['relocation_qualified']
assert doc['twin_helpers']['0x15dd590']['extent_mismatch']
row = dict(old, source=dict(path=code, encoding='binary', offset=0, length=end-a, body_sha256=pins[code]),
           evidence=record, label='native-tls 0.2.14 TlsStream::shutdown, split OpenSSL conversion',
           boundary_basis='Complete FDE, matching CFI without LSDA, direct caller and full ThinLTO STT_FUNC.',
           prior_candidate=old, relocations=dict(path=record, pointer=['records', 0, 'relocations']))
assert current in (old, row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-tls-shutdown-conversion'
    replace_windows([row], evidence=pins)
elif sys.argv[1:] == ['--dry-run']:
    print('Validated shutdown replacement', hex(a))
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items()) and current == row
    print('Verified shutdown replacement', hex(a))
