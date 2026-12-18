"""Replace the single census candidate in place, preserving its comparison."""
import json
from pathlib import Path
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(here/name) for name in ('records.json','bodies.bin'))
pins = {path:digest(Path(path).read_bytes()) for path in (record,code)}
doc, reg = json.loads(Path(record).read_bytes()), load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
r = doc['records'][0]
assert r['variant'] == 'full' and r['relocation_qualified']
assert r['start'] == 0x15768d0 and r['end'] == 0x1576a3a and r['source_offset'] == 0
assert digest(Path(code).read_bytes()[:362]) == r['source_body_sha256']
current, = [w for w in reg['windows'] if w['target']=='node115'
            and w['start'] < r['end'] and w['end'] > r['start']]
old = current.get('prior_candidate',current)
assert old['id'] == 'node115-i3929-hse-15768d0' and old['dependency'] == 'vendored-crates'
assert old['component'] == 'foundation'
assert all(old[k] == r[k] for k in ('start','end','target_body_sha256'))
assert old['source']['body_sha256'] == '261a2870af7bbeabe1167e8edcd69b01ff3ea45ef763a62f384b8e6b569fbcd7'
row = dict(old, source=dict(path=code,encoding='binary',offset=0,length=r['bytes'],
                            body_sha256=r['source_body_sha256']), evidence=record,
           source_kind='Rust 1.95.0 ThinLTO, serde 1.0.229, serde_json 1.0.152',
           label='serde_json::de::from_str::<Value> (0x15768d0)',
           boundary_basis='Complete FDE and STT_FUNC, CFI, 40 LSDA bytes, three caller edges and recursive Value path.',
           prior_candidate=old, relocations=dict(path=record,pointer=['records',0,'relocations']))
assert current in (old,row)
if sys.argv[1:] == ['--apply']:
    replace_windows([row],evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified 0x15768d0 and retained census partial')
