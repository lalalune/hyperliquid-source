"""Register only the new journal writer in the same shard as the transient map lookup."""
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
w = doc['writer']
a, end = doc['frame']['start'], doc['frame']['end']
assert (a, end) == (0x2972390, 0x2972c20)
assert w['source_body_sha256'] == pins[code] and w['relocation_qualified']
assert len(Path(code).read_bytes()) == w['source_size'] == end-a
shard = 'research/byte-windows/dep-vendored-crates-06.json'
lookup, = [x for x in json.loads(Path(shard).read_bytes())['windows']
           if x['target'] == 'node115' and x['start'] == 0x295f490]
assert (lookup['component'], lookup['dependency']) == ('foundation', 'vendored-crates')
row = dict(id='node115-revm-journal-2972390', label='revm-context 41.0.0 JournalInner::tstore',
           component='foundation', dependency='vendored-crates', target='node115',
           start=a, end=end, target_body_sha256=doc['target_body_sha256'],
           source=dict(path=code, encoding='binary', offset=0, length=end-a, body_sha256=pins[code]),
           source_kind='Rust REVM 41.0.0 ThinLTO', evidence=record,
           boundary_basis='Complete .text FDE and STT_FUNC, matching CFI, no LSDA, TSTORE caller 0x2994f0c.',
           relocations=dict(path=record, pointer=['writer', 'relocations']))
existing = [x for x in reg['windows'] if x['target']=='node115' and x['start'] < end and a < x['end']]
assert existing in ([], [row])
if sys.argv[1:] == ['--apply']:
    upsert_windows([row], shard=shard, evidence=pins)
else:
    assert not sys.argv[1:] and existing == [row]
    assert row in json.loads(Path(shard).read_bytes())['windows']
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified the journal writer registration')
