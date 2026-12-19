"""Replace only the existing tracked JSON error entry through the shard-aware registrar."""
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
for i, (a, element) in enumerate([(0x2ca3ba0, 'Tracked')]):
    r = doc['records'][i]
    assert r['start'] == a and r['variant'] == 'keep' and r['relocation_qualified']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+219]) == r['source_body_sha256']
    current, = [w for w in reg['windows'] if w['target'] == 'node115'
                and w['start'] < r['end'] and w['end'] > a]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse3-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['component'] == 'foundation' and old['source']['body_sha256'] == (
        '6aeaa85cf71471b1ddd870b4375c7f2e21f2ca1ad686c2fc99b6356cd45d8968')
    assert all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
    row = dict(old, source=dict(path=code, encoding='binary', offset=off, length=219,
                                body_sha256=r['source_body_sha256']), evidence=report,
               source_kind='Rust 1.95.0 ThinLTO, serde_path_to_error 0.1.17, serde_json 1.0.152',
               label=f'serde_path_to_error::Error<serde_json::Error> cleanup ({a:#x})',
               boundary_basis='Complete FDE and STT_FUNC, CFI, LSDA, vtable and boxing cleanup.',
               prior_candidate=old, relocations=dict(path=report, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    if not sys.argv[1:]:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    print('Verified tracked JSON destructor and retained HSE3 candidate')
