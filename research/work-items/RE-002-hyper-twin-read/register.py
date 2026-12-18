"""Upgrade two previously failed vendored H1 candidates and add one full caller."""
import json
from pathlib import Path
import sys

sys.path.insert(0, 'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, upsert_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record, code = (str(p/f) for f in ('records.json','bodies.bin'))
pins = {path:digest(Path(path).read_bytes()) for path in (record,code)}
doc, reg = json.loads(Path(record).read_bytes()), load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
shard = 'research/byte-windows/dep-vendored-crates-01.json'
rows, windows = [], [w for w in reg['windows'] if w['target'] == 'node115']
for index,a in [(0,0x2afe4c0),(1,0x2afe950),(8,0x2aff2e0)]:
    r = doc['records'][index]
    off, end = r['source_offset'],r['end']
    assert r['start'] == a and r['relocation_qualified'] and r['branch'] == 1
    assert digest(Path(code).read_bytes()[off:off+end-a]) == r['source_body_sha256']
    present = [w for w in windows if w['start'] < end and a < w['end']]
    if index < 2:
        current, = present
        old = current.get('prior_candidate',current)
        assert old['dependency'] == 'vendored-crates' and old['id'] == f'node115-i3929-hse-{a:x}'
        assert (old['start'],old['end'],old['target_body_sha256']) == (a,end,r['target_body_sha256'])
        assert old['source']['body_sha256'] == doc['records'][index+12]['source_body_sha256']
        sibling = doc['records'][index+3]
        assert sibling['linked_va'] != r['linked_va'] and sibling['symbol'] != r['symbol']
        assert r['units'] == 12 and all(c['relocation_qualified'] for c in r['calls'])
        row = dict(old,prior_candidate=old)
    else:
        assert r['units'] == 4 and r['calls'][0]['start'] == 0x2afe4c0
        row = dict(id='node115-hyper-twin-read-2aff2e0',start=a,end=end,component='foundation',
                   dependency='vendored-crates',target='node115',target_body_sha256=r['target_body_sha256'])
    row.update(source=dict(path=code,encoding='binary',offset=off,length=end-a,
                           body_sha256=r['source_body_sha256']),evidence=record,
               source_kind='Rust 1.95.0 ThinLTO, two Hyper TLS clients',
               label=f"Hyper 0.14.16 H1 Conn::{r['role']} ({r['units']} root CGUs)",
               boundary_basis='Full .text FDE and object STT_FUNC, matching CFI and LSDA, separate linked instances.',
               relocations=dict(path=record,pointer=['records',index,'relocations']))
    assert present in ([old],[row]) if index < 2 else present in ([],[row])
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    upsert_windows(rows, shard=shard, evidence=pins)
else:
    assert not sys.argv[1:] and all(row in windows for row in rows)
    assert rows[2] in json.loads(Path(shard).read_bytes())['windows']
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified both H1 replacements, prior candidates and 0x2aff2e0 caller')
