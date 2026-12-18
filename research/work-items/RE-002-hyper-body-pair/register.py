"""Upgrade the original vendored Hyper row in place, retaining the failed candidate."""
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
first, r = doc['records'][:2]
assert first['units'] == r['units'] == 4 and first['symbol'] != r['symbol']
assert first['linked']['constructor'] != r['linked']['constructor']
assert first['linked']['table'] != r['linked']['table']
assert first['source_body_sha256'] == r['source_body_sha256']
a, end = r['start'], r['end']
assert a == 0x2cc9fe0 and end == a+396 and r['source_offset'] == 396
assert digest(Path(code).read_bytes()[396:792]) == r['source_body_sha256']
assert r['relocation_qualified'] and first['relocation_qualified']
windows = [w for w in reg['windows'] if w['target'] == 'node115']
sibling, = [w for w in windows if w['start'] == 0x1741830]
assert sibling['source']['body_sha256'] == first['source_body_sha256']
current, = [w for w in windows if w['start'] < end and a < w['end']]
old = current.get('prior_candidate', current)
assert old['dependency'] == 'vendored-crates' and old['id'] == 'node115-i3929-hse2-2cc9fe0'
assert (old['start'],old['end'],old['target_body_sha256']) == (a,end,r['target_body_sha256'])
assert old['source']['body_sha256'] == '0fdfc9ed1c48a88a7dba3bd771d20d1d55fa68f3a5bc9f2d82d012f3097ab4e1'
row = dict(old, source=dict(path=code, encoding='binary', offset=396, length=396,
                            body_sha256=r['source_body_sha256']), evidence=record,
           source_kind='Rust 1.95.0 ThinLTO Hyper 0.14.16 dual client probe',
           label='Hyper Error::new_body_write via h2 send_eos_frame at 0x2b91650',
           boundary_basis='Full .text FDE, STT_FUNC, CFI and LSDA. Distinct linked callers, tables and cleanup.',
           prior_candidate=old, relocations=dict(path=record, pointer=['records',1,'relocations']))
assert current in (old,row)
if sys.argv[1:] == ['--apply']:
    upsert_windows([row], shard='research/byte-windows/dep-vendored-crates-01.json', evidence=pins)
else:
    assert not sys.argv[1:] and current == row
    assert all(reg['evidence_sha256'][k] == v for k,v in pins.items())
    print('Verified 0x2cc9fe0 and preserved prior candidate')
