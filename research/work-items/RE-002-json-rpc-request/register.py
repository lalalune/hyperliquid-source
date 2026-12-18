"""Recover the old reader and add its previously uncovered struct decoder."""
import json
from pathlib import Path
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(here/name) for name in ('records.json','bodies.bin'))
pins = {path:digest(Path(path).read_bytes()) for path in (record,code)}
doc, reg = json.loads(Path(record).read_bytes()), load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
shard='research/byte-windows/dep-vendored-crates-01.json'
new=[]
for i,(a,n,label) in enumerate([(0x1d78410,367,'from_str'),(0x1f1ce50,4924,'deserialize_struct')]):
    r=doc['records'][i]
    assert r['variant']=='full' and r['relocation_qualified']
    assert r['start']==a and r['end']==a+n
    off=r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+n])==r['source_body_sha256']
    current=[w for w in reg['windows'] if w['target']=='node115' and w['start']<a+n and w['end']>a]
    if i==0:
        existing,=current
        old=existing.get('prior_candidate',existing)
        assert old['id']=='node115-i3929-hse2-1d78410'
        assert old['dependency']=='vendored-crates' and old['component']=='foundation'
        assert old['source']['body_sha256']=='30ca5c35c3cfc96d16609348ebe03a4ba521918caac66229cd453e7b17e854df'
        assert all(old[k]==r[k] for k in ('start','end','target_body_sha256'))
        row=dict(old,prior_candidate=old)
    else:
        row=dict(id='node115-request-struct-1f1ce50',target='node115',component='foundation',
                 dependency='vendored-crates',start=a,end=a+n,target_body_sha256=r['target_body_sha256'])
    row.update(source=dict(path=code,encoding='binary',offset=off,length=n,body_sha256=r['source_body_sha256']),
               label='serde_json '+label+' for jsonrpsee_types::Request',
               source_kind='Rust 1.95.0 ThinLTO, jsonrpsee-types 0.26.1, serde_json 1.0.152',
               boundary_basis='Full FDE and STT_FUNC, CFI, LSDA, reader call, Request fields and vtables.',
               evidence=record,relocations=dict(path=record,pointer=['records',i,'relocations']))
    assert current==[row] or (sys.argv[1:]==['--apply'] and current==([old] if i==0 else []))
    new.append(row)
if sys.argv[1:]==['--apply']:
    upsert_windows(new,shard=shard,evidence=pins)
else:
    assert not sys.argv[1:] and new[1] in json.loads(Path(shard).read_bytes())['windows']
    assert all(reg['evidence_sha256'][k]==v for k,v in pins.items())
    print('Verified Request decoder 0x1f1ce50 and reader 0x1d78410')
