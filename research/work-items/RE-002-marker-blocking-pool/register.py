"""Replace only the existing two inline HSE entries through the shard-aware registrar."""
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
for i, a in enumerate([0x2b3b3e0, 0x2b3d250]):
    r = doc['records'][i]
    assert r['start'] == a and r['source_length'] == 743 and r['relocation_qualified']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+743]) == r['source_body_sha256']
    current, = [w for w in reg['windows'] if w['target'] == 'node115'
                and w['start'] < r['end'] and w['end'] > a]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['component'] == 'foundation' and old['source']['body_sha256'] == (
        '9c10c953431297ad9a5de0b50480566bef659d68c3871d09d570c5b0f1992bde')
    assert all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
    row = dict(old, source=dict(path=code, encoding='binary', offset=off, length=743,
                                body_sha256=r['source_body_sha256']), evidence=report,
               source_kind='Rust 1.95.0 ThinLTO, Tokio 1.53.1, anyhow 1.0.86',
               label=f'Tokio blocking pool spawn_blocking for marker worker ({a:#x})',
               boundary_basis='Complete FDE and STT_FUNC, CFI, LSDA, caller Location, Cell destructor and distinct task tables.',
               prior_candidate=old, relocations=dict(path=report, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    if not sys.argv[1:]:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    print('Verified two blocking constructors and both retained HSE candidates')
