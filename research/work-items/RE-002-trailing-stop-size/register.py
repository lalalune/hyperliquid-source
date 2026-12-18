"""Replace the single p15 candidate in place, preserving its comparison."""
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
assert r['variant'] == 'visitor' and r['relocation_qualified']
assert r['start'] == 0x3a8cb60 and r['end'] == 0x3a8e36d and r['source_offset'] == 0
assert digest(Path(code).read_bytes()[:6157]) == r['source_body_sha256']
current, = [w for w in reg['windows'] if w['target']=='node115'
            and w['start'] < r['end'] and w['end'] > r['start']]
old = current.get('prior_candidate',current)
assert old['id'] == 'node115-vc15-content-3a8cb60' and old['dependency'] == 'vendored-crates'
assert old['component'] == 'action-wire'
assert all(old[k] == r[k] for k in ('start','end','target_body_sha256'))
assert old['source']['body_sha256'] == '4df2131d373dff6bb6c364eab2ee3ab8f69a2df7645a5131dacf47045a37edc8'
row = dict(old, source=dict(path=code,encoding='binary',offset=0,length=r['bytes'],
                            body_sha256=r['source_body_sha256']), evidence=record,
           source_kind='Rust 1.95.0 ThinLTO, serde 1.0.229, serde_json 1.0.152',
           label='Serde ContentDeserializer::deserialize_struct, TrailingStopOrderAction (0x3a8cb60)',
           boundary_basis='Complete FDE and STT_FUNC, CFI, 240 LSDA bytes, 33 dispatch entries and nested size calls.',
           prior_candidate=old, relocations=dict(path=record,pointer=['records',0,'relocations']))
assert current in (old,row)
if sys.argv[1:] == ['--apply']:
    replace_windows([row],evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified 0x3a8cb60 and retained p15 partial')
