"""Add only the Locus consume_iter body. No credit for the two existing drops. MIT."""
import json
from pathlib import Path
import sys

from worker import A, HERE, SHA, digest, frames, read
sys.path.insert(0,'tools')
from vaults_registry_i3925 import load, upsert_windows

p = HERE.relative_to(Path.cwd())
assert p == Path('research/work-items/RE-002-rayon-locus-worker')
record, code = [str(p/f) for f in ('records.json','worker.bin')]
pins = {k:digest(Path(k).read_bytes()) for k in (record,code)}
reg = load()
doc = json.loads(Path(record).read_bytes())
r = doc['layout'][0]
assert doc['target_sha256'] == SHA == reg['targets']['node115']['sha256']
assert r['relocation_qualified'] and r['start'] == A and '6Folder12consume_iter' in r['symbol']
assert r['end'] == frames[A]['end'] == A+438 and len(Path(code).read_bytes()) == 438
assert r['target_body_sha256'] == digest(read(A,438,'.text')) and r['source_body_sha256'] == pins[code]
assert doc['plain'][0]['extent_mismatch'] and all(d['relocation_qualified'] for d in doc['layout'][2:4])
shard = 'research/byte-windows/deps-rayon-bridge-jobs.json'
row = dict(id='node115-rayon-locus-worker-457ccb0', target='node115', component='foundation',
           dependency='vendored-crates', start=A, end=r['end'], evidence=record,
           source_kind='Rayon 1.10.0 and Rust 1.95.0 ThinLTO with modeled snapshot writer',
           label='Rayon Folder::consume_iter for Locus root group zip with child replacement',
           boundary_basis='Full FDE, STT_FUNC, CFI, LSDA, bridge caller and both recursive slot drops',
           target_body_sha256=r['target_body_sha256'],
           source=dict(path=code, encoding='binary', offset=0, length=438, body_sha256=pins[code]),
           relocations=dict(path=record, pointer=['layout',0,'relocations']))
overlaps = [w for w in reg['windows'] if w['target']=='node115' and w['start']<A+438 and w['end']>A]
assert overlaps in ([], [row])
if sys.argv[1:] == ['--apply']:
    upsert_windows([row], shard=shard, evidence=pins)
else:
    assert not sys.argv[1:] and overlaps == [row]
    assert row in json.loads(Path(shard).read_bytes())['windows']
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified',row['id'])

data, path = [str(p/f) for f in ('bridge.json','bridge.bin')]
evidence = {k:digest(Path(k).read_bytes()) for k in (data,path)}
doc = json.loads(Path(data).read_bytes())
r = doc['cgu14']
assert doc['target_sha256'] == SHA and r['relocation_qualified']
assert r['start'] == 0x3ebe3f0 and r['end'] == frames[r['start']]['end'] == r['start']+575
assert r['target_body_sha256'] == digest(read(r['start'],575,'.text'))
assert r['source_body_sha256'] == evidence[path] and len(Path(path).read_bytes()) == 575
assert r['witnesses'][0]['source_body_sha256'] == pins[code] and not doc['cgu13']['relocation_qualified']
bridge = dict(row, id='node115-rayon-locus-bridge-3ebe3f0', start=r['start'], end=r['end'],
              label='Rayon zip bridge for Locus root dispatch with 24 and 16 byte strides',
              boundary_basis='Complete FDE, STT_FUNC, CFI, split call graph, serial worker and panic locations',
              evidence=data, target_body_sha256=r['target_body_sha256'],
              source=dict(path=path, encoding='binary', offset=0, length=575, body_sha256=evidence[path]),
              relocations=dict(path=data, pointer=['cgu14','relocations']))
matches = [w for w in reg['windows'] if w['target']=='node115' and w['start']<r['end'] and w['end']>r['start']]
assert matches in ([], [bridge])
if sys.argv[1:] == ['--apply']:
    upsert_windows([bridge], shard=shard, evidence=evidence)
else:
    assert matches == [bridge] and bridge in json.loads(Path(shard).read_bytes())['windows']
    assert all(reg['evidence_sha256'][k] == v for k,v in evidence.items())
    print('Verified',bridge['id'])
