"""Replace only the existing ordered map clone through the shard-aware registrar."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
report, code = [str(here / name) for name in ('records.json', 'bodies.bin')]
pins = {path: digest(Path(path).read_bytes()) for path in (report, code)}
doc, reg = json.loads(Path(report).read_bytes()), load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
assert pins[code] == doc['bodies_sha256']
rows = []
for i, (a, element) in enumerate([(0x15537a0, 'Map')]):
    r = doc['records'][i]
    assert r['start'] == a and r['variant'] == 'probe' and r['relocation_qualified']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+424]) == r['source_body_sha256']
    current, = [w for w in reg['windows'] if w['target'] == 'node115'
                and w['start'] < r['end'] and w['end'] > a]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['component'] == 'foundation' and old['source']['body_sha256'] == (
        'fd95fb9dc2c3c5207ea28569abca55ebe177b10cf5f80d47029f0862448d8df1')
    assert all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
    row = dict(old, source=dict(path=code, encoding='binary', offset=off, length=424,
                                body_sha256=r['source_body_sha256']), evidence=report,
               source_kind='Rust 1.95.0 ThinLTO, indexmap 2.7.1, hashbrown 0.15.2, serde_json 1.0.152',
               label=f'IndexMapCore<String, serde_json::Value>::clone ({a:#x})',
               boundary_basis='Complete FDE and STT_FUNC, CFI, LSDA, recursive bucket clone edges.',
               prior_candidate=old, relocations=dict(path=report, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    if not sys.argv[1:]:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    print('Verified ordered JSON clone and retained HSE candidate')
