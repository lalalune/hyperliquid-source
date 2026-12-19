"""Replace only the existing two inline HSE2 entries through the shard-aware registrar."""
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
for i, a in enumerate([0x143aa90, 0x144bf30]):
    r = doc['records'][i]
    assert r['start'] == a and r['source_length'] == 513 and r['relocation_qualified']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+513]) == r['source_body_sha256']
    current, = [w for w in reg['windows'] if w['target'] == 'node115'
                and w['start'] < r['end'] and w['end'] > a]
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse2-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['component'] == 'foundation' and old['source']['body_sha256'] == (
        '46c23a95d5daf5808cee921a07b64e9dbc10f197db89f551f5e139e8cf20520e')
    assert all(old[k] == r[k] for k in ('start', 'end', 'target_body_sha256'))
    row = dict(old, source=dict(path=code, encoding='binary', offset=off, length=513,
                                body_sha256=r['source_body_sha256']), evidence=report,
               source_kind='Rust 1.95.0 ThinLTO, alloy-trie 0.9.5, alloy-primitives 1.6.1',
               label=f'Option<alloy_trie::proof::ProofRetainer> cleanup ({a:#x})',
               boundary_basis='Complete FDE and STT_FUNC, CFI, LSDA, both HashBuilder edges and both local cleanups.',
               prior_candidate=old, relocations=dict(path=report, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    if not sys.argv[1:]:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    print('Verified two retainer drops and both retained HSE2 candidates')
