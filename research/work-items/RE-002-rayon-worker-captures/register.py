"""Replace just the two unqualified vendored Rayon candidates in their current registry."""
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
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
windows = [w for w in reg['windows'] if w['target'] == 'node115']
rows = []
for i,a in enumerate([0x3b917f0,0x3b91980]):
    r = doc['records'][i]
    assert r['start'] == a and r['relocation_qualified'] and r['variant'] == 'main'
    assert all(h['relocation_qualified'] for h in r['helpers'][1:])
    n, off = r['bytes'], r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+n]) == r['source_body_sha256']
    current, = [w for w in windows if w['start'] < a+n and w['end'] > a]
    old = current.get('prior_candidate',current)
    assert old['id'] == f'node115-i3929-hse2-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'],old['end'],old['target_body_sha256']) == (a,a+n,r['target_body_sha256'])
    assert old['source']['body_sha256'] == r['previous']
    row = dict(old, source=dict(path=code,encoding='binary',offset=off,length=n,
                               body_sha256=r['source_body_sha256']), evidence=record,
               source_kind=f"Rust 1.95.0 ThinLTO rayon-core 1.12.1, 16 CGUs",
               label=f"rayon-core in_worker, {r['capture']}-byte capture at {a:#x}",
               boundary_basis='Full .text FDE and STT_FUNC, CFI, TLS relaxation, registry, callback and two queue paths.',
               prior_candidate=old, relocations=dict(path=record,pointer=['records',i,'relocations']))
    assert current in (old,row)
    if sys.argv[1:] != ['--apply']:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Two Rayon dispatchers verified with their original candidates')
