"""Supersede just the two existing HSE2 comparisons, retaining both original rows."""
import json
from pathlib import Path
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
report, code = [str(here/name) for name in ('records.json','bodies.bin')]
pins = {path:digest(Path(path).read_bytes()) for path in (report,code)}
doc, reg = json.loads(Path(report).read_bytes()), load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
rows = []
for i, (a,name,previous) in enumerate([
        (0x26ec830, 'SeqAccess::next_element_seed', '08f11323bca572994778270a9082e35e60b98056e66f6678461a15743fea83f0'),
        (0x26fc5c0, 'TrackedSeed::deserialize', 'f2c6330b3e9125f2fca0408ef9fff9d4e22ede6e2344c7529641f76530a41ac3')]):
    r = doc['records'][i]
    assert r['start'] == a and r['variant']=='content' and r['relocation_qualified']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+r['bytes']]) == r['source_body_sha256']
    current, = [w for w in reg['windows'] if w['target']=='node115'
                and w['start'] < r['end'] and w['end'] > a]
    old = current.get('prior_candidate',current)
    assert old['id']==f'node115-i3929-hse2-{a:x}' and old['dependency']=='vendored-crates'
    assert old['component']=='foundation' and old['source']['body_sha256']==previous
    assert all(old[k]==r[k] for k in ('start','end','target_body_sha256'))
    row = dict(old, source=dict(path=code,encoding='binary',offset=off,length=r['bytes'],
                                body_sha256=r['source_body_sha256']), evidence=report,
               source_kind='Rust 1.95.0 ThinLTO, serde_path_to_error 0.1.17, serde_json 1.0.152',
               label=f'serde_path_to_error::{name} with Serde ContentVisitor ({a:#x})',
               boundary_basis='Complete FDE and STT_FUNC, CFI, LSDA, tracked JSON edges and shared Track::trigger_impl.',
               prior_candidate=old, relocations=dict(path=report,pointer=['records',i,'relocations']))
    assert current in (old,row)
    if not sys.argv[1:]:
        assert current == row
    rows.append(row)
if sys.argv[1:]==['--apply']:
    replace_windows(rows,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k]==v for k,v in pins.items())
    print('Verified two tracked Content adapters and both retained HSE2 partials')
