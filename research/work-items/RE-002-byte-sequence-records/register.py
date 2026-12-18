"""Replace the four existing inline vendored-crates rows in their original location."""
import json
from pathlib import Path
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(p/f) for f in ('records.json','bodies.bin'))
pins = {path:digest(Path(path).read_bytes()) for path in (record,code)}
doc, reg = json.loads(Path(record).read_bytes()), load()
assert doc['target_sha256']==reg['targets']['node115']['sha256']
windows = [w for w in reg['windows'] if w['target']=='node115']
rows = []
for i,a in enumerate([0x233dfb0,0x2340540,0x3b6c9e0,0x3b703a0]):
    r = doc['records'][i]
    assert r['start']==a and r['relocation_qualified'] and r['variant'] in ('copied','cloned')
    n, off = r['bytes'], r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+n])==r['source_body_sha256']
    current, = [w for w in windows if w['start']<a+n and w['end']>a]
    old = current.get('prior_candidate',current)
    assert old['id']==f'node115-i3929-hse3-{a:x}' and old['dependency']=='vendored-crates'
    assert (old['start'],old['end'],old['target_body_sha256'])==(a,a+n,r['target_body_sha256'])
    assert old['source']['body_sha256']=='f7043108c41ca8ef4cca8c9f7bc8708a7889389a5c7eeca886e9f6438a56048d'
    kind = bytes.fromhex(r['literal']).decode()
    row = dict(old, source=dict(path=code,encoding='binary',offset=off,length=n,
                               body_sha256=r['source_body_sha256']), evidence=record,
               source_kind='Rust 1.95.0 ThinLTO serde_core 1.0.229 and rmp-serde 1.3.0',
               label=f'SeqDeserializer byte fallback for {kind} at {a:#x} (layout probe, paired body)',
               boundary_basis='Full FDE and STT_FUNC, CFI, parent, visitor, Expected vtable, literal and error constructor',
               prior_candidate=old, relocations=dict(path=record,pointer=['records',i,'relocations']))
    assert current in (old,row)
    if sys.argv[1:] != ['--apply']:
        assert current==row
    rows.append(row)
if sys.argv[1:]==['--apply']:
    replace_windows(rows,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k]==v for k,v in pins.items())
    print('Four byte readers verified with their original candidates')
