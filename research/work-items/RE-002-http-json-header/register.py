"""Upgrade the inline HSE2 candidate, preserving its complete prior evidence."""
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
r, = doc['records']
assert r['start'] == 0x2acc470 and r['mode'] == 'import' and r['relocation_qualified']
assert pins[code] == doc['bodies_sha256'] == r['source_body_sha256']
current, = [w for w in reg['windows'] if w['target'] == 'node115'
            and w['start'] < r['end'] and w['end'] > r['start']]
old = current.get('prior_candidate', current)
assert old['id'] == 'node115-i3929-hse2-2acc470' and old['dependency'] == 'vendored-crates'
assert old['component'] == 'foundation' and old['source']['body_sha256'] == (
    '11f1e790c4d76e203f4bb20feb422f840e74f3898b1ddc49a91abe595a172770')
assert all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
row = dict(old, source=dict(path=code, encoding='binary', offset=0, length=1008,
                            body_sha256=pins[code]), evidence=report,
           source_kind='Rust 1.95.0 ThinLTO, http 0.2.12, bytes 1.11.1',
           label='http::response::Builder::header at 0x2acc470 (JSON Content-Type caller)',
           boundary_basis='Full FDE and STT_FUNC, CFI, LSDA, five direct helpers and three Bytes vtables.',
           prior_candidate=old, relocations=dict(path=report, pointer=['records', 0, 'relocations']))
assert current in (old, row)
if sys.argv[1:] == ['--apply']:
    replace_windows([row], evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    print('Verified one header window and its prior HSE2 comparison')
