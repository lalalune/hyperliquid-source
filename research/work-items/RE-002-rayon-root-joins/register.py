"""Keep original HSE evidence and extend the existing Rayon dependency shard. MIT."""
import json
from pathlib import Path
import sys

from jobs115 import CASES, DROPS, HERE, SHA, digest, frames, read
sys.path.insert(0, 'tools')
from vaults_registry_i3925 import load, upsert_windows

p = HERE.relative_to(Path.cwd())
record, code = [str(p/f) for f in ('records.json', 'bodies.bin')]
pins = {s:digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
blob = Path(code).read_bytes()
shard = 'research/byte-windows/deps-rayon-bridge-jobs.json'
reg = load()
assert SHA == doc['target_sha256'] == reg['targets']['node115']['sha256']
assert [r['start'] for r in doc['records']] == CASES
roles = ['join_context (983 B)', 'join_context (964 B)', 'queued StackJob', 'inline StackJob']
labels = [f'Rayon {role} for modeled zip try_for_each via {bridge}'
          for bridge in ['0x3ebe3f0','0x5b37320'] for role in roles]
labels += ['Rayon zip try_for_each StackJob cleanup via 0x2957750',
           'Rayon zip try_for_each StackJob cleanup via 0x35cce20',
           'Rayon Chain StackJob cleanup with 20-byte list elements']
rows = []
for i, (r, label) in enumerate(zip(doc['records'], labels, strict=True)):
    a, end, pos = r['start'], r['end'], r['source_offset']
    assert r['version'] == '1.12.1' and r['relocation_qualified']
    assert end == frames[a]['end'] == a+r['source_length']
    assert digest(blob[pos:pos+end-a]) == r['source_body_sha256']
    assert digest(read(a, end-a, '.text')) == r['target_body_sha256']
    matches = [w for w in reg['windows'] if w['target'] == 'node115' and a < w['end'] and w['start'] < end]
    row = dict(id=f'node115-rayon-root-joins-{a:x}', target='node115', component='foundation',
               dependency='vendored-crates', start=a, end=end, label=label, evidence=record,
               source_kind='Rayon 1.10.0, rayon-core 1.12.1 and Rust layout probe, ThinLTO',
               boundary_basis='Full FDE and STT_FUNC, CFI, LSDA and individual call destinations',
               target_body_sha256=r['target_body_sha256'],
               source=dict(path=code, encoding='binary', offset=pos, length=end-a,
                           body_sha256=r['source_body_sha256']),
               relocations=dict(path=record, pointer=['records', i, 'relocations']))
    if a in DROPS:
        current, = matches
        old = current.get('prior_candidate', current)
        assert old['id'] == f'node115-i3929-hse-{a:x}' and old['evidence'].endswith(
            '/RE-002-i3929-harness-same-extent-census/census.json')
        assert all(row[k] == old[k] for k in ('start','end','target_body_sha256','component','dependency'))
        assert old['source']['body_sha256'] == r['prior']['source_sha256'] and r['prior']['differences']
        row.update(id=old['id'], prior_candidate=old)
        assert current in (old, row)
    else:
        assert matches in ([], [row])
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    upsert_windows(rows, shard=shard, evidence=pins)
else:
    assert not sys.argv[1:] and all(row in reg['windows'] for row in rows)
    assert all(row in json.loads(Path(shard).read_bytes())['windows'] for row in rows[:-3])
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified 8 new Rayon windows and 3 HSE replacements')
