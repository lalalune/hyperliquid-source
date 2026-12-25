"""Replace the four existing vendored HSE entries through the owning registry."""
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
blob = Path(code).read_bytes()
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256']
names = {
    0x15e2020: 'Hyper 0.14.16 Exec::execute for a TLS client connection',
    0x15c8880: 'Tokio 1.53.1 spawn called by Hyper Exec at 0x15e20c1',
    0x16f21f0: 'Hyper 0.14.16 HTTP/1 Conn<MaybeHttpsStream<TcpStream>, Bytes, Client> drop',
    0x2a98950: 'futures-util 0.3.31 TryFlatten drop in Hyper TLS client connect',
}
assert [r['start'] for r in doc['records']] == list(names)
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    current, = [w for w in reg['windows'] if w['target']=='node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    prefix = 'hse2' if a in (0x15e2020, 0x16f21f0) else 'hse'
    assert old['id'] == f'node115-i3929-{prefix}-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    pos = r['source_offset']
    assert digest(blob[pos:pos+end-a]) == r['source_body_sha256']
    assert r['relocation_qualified'] and not r['previous']['relocation_qualified']
    row = dict(old, source=dict(path=code, encoding='binary', offset=pos, length=end-a,
                                body_sha256=r['source_body_sha256']),
               evidence=record, label=names[a],
               boundary_basis='Complete FDE, matching CFI and LSDA, direct caller and full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-hyper-executor-spawn'
    replace_windows(rows, evidence=pins)
elif sys.argv[1:] == ['--dry-run']:
    print('Validated four replacements')
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified', [hex(a) for a in names])
