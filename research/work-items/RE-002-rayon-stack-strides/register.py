"""Replace only the six original unqualified dependency candidates."""
from pathlib import Path
import json
import sys

sys.path.insert(0,'tools')
from byte_progress import digest
from vaults_registry_i3925 import load, replace_windows

p = Path(__file__).resolve().parent.relative_to(Path.cwd())
record,code = (str(p/f) for f in ('records.json','bodies.bin'))
pins = {path:digest(Path(path).read_bytes()) for path in (record,code)}
doc,reg = json.loads(Path(record).read_bytes()),load()
assert doc['target_sha256'] == reg['targets']['node115']['sha256']
windows = [w for w in reg['windows'] if w['target'] == 'node115']
rows = []
for i,a in enumerate([0x2a15850,0x2a18220,0x3718a90,0x3722560,0x35c5f60,0x35c5010]):
    index = i if i < 4 else i-2
    job = doc['records'][index]
    r = job if i < 4 else job['inline']
    pointer = ['records',index] + ([] if i < 4 else ['inline']) + ['relocations']
    role = 'execute' if i < 4 else 'run_inline'
    assert r['start'] == a and r['relocation_qualified'] and job['version'] == '1.12.1'
    n,off = r['source_length'],r['source_offset']
    assert digest(Path(code).read_bytes()[off:off+n]) == r['source_body_sha256']
    current, = [w for w in windows if w['start'] < a+n and w['end'] > a]
    old = current.get('prior_candidate',current)
    prefix = 'hse' if i < 2 else 'hse2'
    assert old['id'] == f'node115-i3929-{prefix}-{a:x}' and old['dependency'] == 'vendored-crates'
    assert (old['start'],old['end'],old['target_body_sha256']) == (a,a+n,r['target_body_sha256'])
    assert old['source']['body_sha256'] == r['previous']['source_sha256'] and r['previous']['differences']
    row = dict(old,source=dict(path=code,encoding='binary',offset=off,length=n,
                              body_sha256=r['source_body_sha256']),evidence=record,
               source_kind='Rust 1.95.0 ThinLTO rayon-core 1.12.1 and Rayon 1.10.0',
               label=f"StackJob::{role} via {job['stride']}-byte filter output at {a:#x}",
               boundary_basis='Full .text FDE and STT_FUNC, CFI, LSDA, job pointers and linked bridge calls.',
               prior_candidate=old,relocations=dict(path=record,pointer=pointer))
    assert current in (old,row)
    if sys.argv[1:] != ['--apply']:
        assert current == row
    rows.append(row)
if sys.argv[1:] == ['--apply']:
    replace_windows(rows,evidence=pins)
else:
    assert not sys.argv[1:] and all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Six StackJob replacements verified with original evidence')
