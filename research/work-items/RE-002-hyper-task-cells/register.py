"""Replace the vendored HSE2 partials, retaining each original.

0x15de9c0 and 0x15dfe00 stay with RE-002-i11389-hyper-fork-corestage-drops, which
registered an equal rebuild first; their records here are a second witness only.
"""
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
    0x15de9c0: 'CoreStage drop for Hyper TLS send_request pool future',
    0x15dfe00: 'CoreStage drop for Hyper TLS connection future',
    0x15e4920: 'Box<Cell> drop for Hyper TLS connection, multi_thread handle',
    0x15e4a80: 'Box<Cell> drop for Hyper TLS connection, current_thread handle',
}
assert [r['start'] for r in doc['records']] == list(names)
ELSEWHERE = {0x15de9c0, 0x15dfe00}
rows = []
for i, r in enumerate(doc['records']):
    a, end = r['start'], r['end']
    if a in ELSEWHERE:
        continue
    current, = [w for w in reg['windows'] if w['target'] == 'node115' and w['start'] < end and a < w['end']]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse2-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-wave2/census.json')
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    pos = r['source_offset']
    assert digest(blob[pos:pos+end-a]) == r['source_body_sha256']
    assert r['relocation_qualified'] and not r['prior']['relocation_qualified']
    assert not r['same_extent_control']['relocation_qualified']
    row = dict(old, source=dict(path=code, encoding='binary', offset=pos, length=end-a,
                               body_sha256=r['source_body_sha256']),
               evidence=record, label='Tokio 1.53.1 ' + names[a],
               boundary_basis='Full FDE, matching CFI and LSDA, caller or table references and full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-hyper-task-cells'
    replace_windows(rows, evidence=pins)
elif sys.argv[1:] == ['--dry-run']:
    print('Validated', len(rows), 'replacements')
else:
    assert not sys.argv[1:]
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified', [hex(r['start']) for r in rows])
