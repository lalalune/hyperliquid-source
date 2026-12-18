"""Add only the five complete, previously uncovered visitor and adapter FDEs."""
from pathlib import Path
import json
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
assert str(here)=='research/work-items/RE-002-tracked-content-visitors'
report, code = [str(here/name) for name in ('records.json','bodies.bin')]
pins = {path:digest(Path(path).read_bytes()) for path in (report,code)}
doc, reg = json.loads(Path(report).read_bytes()), load()
assert doc['target_sha256']==reg['targets']['node115']['sha256']
shard = 'research/byte-windows/dep-vendored-crates-06.json'
rows = []
for a,name in [
        (0x21e0cf0,'serde ContentVisitor::visit_map'),
        (0x21e2490,'serde ContentVisitor::visit_seq'),
        (0x26ec710,'serde_path_to_error MapAccess::next_key_seed'),
        (0x2631b90,'serde_core Deserializer::__deserialize_content_v1 (tracked JSON key)'),
        (0x2631fc0,'serde_path_to_error Deserializer::deserialize_any (Content)')]:
    mode = 'reader' if a==0x2631fc0 else 'value'
    (idx,r), = [(i,x) for i,x in enumerate(doc['records']) if x['start']==a and x['variant']==mode]
    assert r['relocation_qualified'] and r['frame']['end']==r['end']==a+r['bytes']
    off = r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+r['bytes']])==r['source_body_sha256']
    row = dict(id=f'node115-tracked-content-{a:x}',start=a,end=r['end'],target='node115',
               component='foundation',dependency='vendored-crates',label=f'{name} ({a:#x})',
               source_kind='Rust 1.95.0 ThinLTO, serde 1.0.229, serde_path_to_error 0.1.17, serde_json 1.0.152, '+mode,
               target_body_sha256=r['target_body_sha256'],evidence=report,
               boundary_basis='Complete ELF FDE, STT_FUNC, CFI, visitor and tracked seed call edges.',
               source=dict(path=code,encoding='binary',offset=off,length=r['bytes'],body_sha256=r['source_body_sha256']),
               relocations=dict(path=report,pointer=['records',idx,'relocations']))
    overlap = [w for w in reg['windows'] if w['target']=='node115' and w['start']<r['end'] and w['end']>a]
    assert overlap==[row] or (not overlap and sys.argv[1:]==['--apply']), overlap
    rows.append(row)
if sys.argv[1:]==['--apply']:
    upsert_windows(rows,shard=shard,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k]==v for k,v in pins.items())
    active = json.loads(Path(shard).read_bytes())['windows']
    assert all(row in active for row in rows)
    print('Five visitor FDEs verified in',shard)
