"""Replace the single census candidate in place, preserving its comparison."""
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
r = doc['records'][0]
assert r['variant'] == 'jem' and r['relocation_qualified']
assert r['start'] == 0x1431c20 and r['end'] == 0x1432056 and r['source_offset'] == 0
assert digest(Path(code).read_bytes()[:1078]) == r['source_body_sha256']
current, = [w for w in reg['windows'] if w['target']=='node115'
            and w['start'] < r['end'] and w['end'] > r['start']]
old = current.get('prior_candidate',current)
assert old['id'] == 'node115-i3929-hse-1431c20' and old['dependency'] == 'vendored-crates'
assert old['component'] == 'foundation'
assert all(old[k] == r[k] for k in ('start','end','target_body_sha256'))
assert old['source']['body_sha256'] == '566bf41e7f345ca1f24af36520625829f0e6b5598ef0ab4bc9bb56bfef38d903'
assert old["source"]["body_sha256"] == doc["records"][12]["source_body_sha256"]
row = dict(old, source=dict(path=code,encoding='binary',offset=0,length=r['bytes'],
                            body_sha256=r['source_body_sha256']), evidence=record,
           source_kind='Rust 1.95.0 ThinLTO, alloy-consensus 2.1.1, bytes 1.11.1',
           label='TxLegacy::rlp_decode_with_signature (0x1431c20)',
           boundary_basis='Complete FDE and STT_FUNC, CFI, 48 LSDA bytes, four caller edges and two Bytes drop paths.',
           prior_candidate=old, relocations=dict(path=record,pointer=['records',0,'relocations']))
assert current in (old,row)
child=doc['records'][1]
a=0x14313f0
assert child['start']==a and child['end']==a+2093 and child['source_offset']==1078
assert child['variant']=='jem' and child['relocation_qualified']
assert digest(Path(code).read_bytes()[1078:1078+2093])==child['source_body_sha256']
decode=dict(id='node115-legacy-rlp-fields-14313f0',start=a,end=a+2093,
            label='TxLegacy::rlp_decode_fields',component='foundation',dependency='vendored-crates',
            target='node115',target_body_sha256=child['target_body_sha256'],
            source_kind=row['source_kind']+', jemalloc ABI model',
            boundary_basis='Full FDE and STT_FUNC, CFI, call from 0x1431c20 and allocator control.',
            source=dict(path=code,encoding='binary',offset=1078,length=2093,body_sha256=child['source_body_sha256']),
            evidence=record,relocations=dict(path=record,pointer=['records',1,'relocations']))
shard='research/byte-windows/dep-vendored-crates-06.json'
found=[w for w in reg['windows'] if w['target']=='node115' and w['start']<a+2093 and w['end']>a]
assert found==[decode] or (not found and sys.argv[1:]==['--apply'])
if sys.argv[1:] == ['--apply']:
    upsert_windows([row,decode],shard=shard,evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    assert decode in json.loads(Path(shard).read_bytes())["windows"]
    print('Verified 0x14313f0 and 0x1431c20 and retained census partial')
