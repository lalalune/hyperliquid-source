"""Replace just the six unqualified vendored Rayon candidates in their current registry."""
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
for a,i in [(0x229b890,0),(0x229b990,1),(0x35c3610,2),(0x35c3a40,3),(0x35c3b40,4),(0x35c3e40,11)]:
    r = doc['records'][i]
    assert r['start'] == a and r['relocation_qualified']
    assert all(h['relocation_qualified'] for h in r['helpers'])
    n, off = r['source_length'], r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+n]) == r['source_body_sha256']
    current, = [w for w in windows if w['start'] < a+n and w['end'] > a]
    old = current.get('prior_candidate',current)
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'],old['end'],old['target_body_sha256']) == (a,a+n,r['target_body_sha256'])
    assert old['source']['body_sha256'] == r['previous']['source_sha256'] and r['previous']['differences']
    row = dict(old, source=dict(path=code,encoding='binary',offset=off,length=n,
                               body_sha256=r['source_body_sha256']), evidence=record,
               source_kind=f"Rust 1.95.0 ThinLTO Rayon 1.10.0, {r['variant']} CGUs",
               label=f"Rayon ListVecFolder::complete, {r['stride']}-byte layout at {a:#x}",
               boundary_basis='Full .text FDE and STT_FUNC, CFI and LSDA. Linked bridges and local cleanup comparisons.',
               prior_candidate=old, relocations=dict(path=record,pointer=['records',i,'relocations']))
    assert current in (old,row)
    if sys.argv[1:] != ['--apply']:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Six Rayon completions verified with their original candidates')
