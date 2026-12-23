"""Register two Tower windows and upgrade two old HSE candidates in place.

RE-002-i3929-p01-axum-into-route holds the window of 0x2dd6b50 on main; its record here is
a second witness and is not registered.
"""
import json
from pathlib import Path
import sys

sys.path[:0] = ['tools', 'research/work-items/RE-002-node115-part-vendored-crates-14-idna']
from packet import write_shard
from vaults_registry_i3925 import load, replace_windows
from compare_route import BOX, CALL, CLONE, DROP, HERE, ROUTE, SHA, digest, read

p = HERE.relative_to(Path.cwd())
record, code = [str(p/f) for f in ('records.json', 'bodies.bin')]
pins = {s: digest(Path(s).read_bytes()) for s in (record, code)}
doc = json.loads(Path(record).read_bytes())
blob = Path(code).read_bytes()
reg = load()
assert reg['targets']['node115']['sha256'] == doc['target_sha256'] == SHA
names = {
    BOX: 'Tower BoxCloneService::new in isolated service constructor',
    CLONE: 'Tower CloneService::clone_box for 40-byte Axum service',
    CALL: 'Tower MapFuture call with mapped Axum response and modeled handler future',
    DROP: 'Tower MapFuture<Axum HandlerService> drop with modeled route state',
    ROUTE: 'Axum handler closure drop with modeled route state',
}
assert [r['start'] for r in doc['records']] == list(names)
shard = 'research/byte-windows/dep-vendored-axum-route-service.json'
prefix = 'node115-axum-route-service'
kind = 'Tower 0.4.13 and Axum 0.6.20 with independent Rust layout probe'
plan = dict(id=prefix, shard=shard, ownership=[
    dict(symbol=tag, component='foundation', dependency='vendored-crates',
         source_kind=kind, label=names[a]) for a, tag in [(CLONE, '9clone_box17'), (CALL, '4call17')]])
existing = json.loads(Path(shard).read_bytes())['windows'] if Path(shard).exists() else []
assert not existing or [r['start'] for r in existing] == [CLONE, CALL]
rows, added = [], []
for i, r in enumerate(doc['records']):
    a, end, pos = r['start'], r['end'], r['source_offset']
    overlaps = [w for w in reg['windows'] if w['target'] == 'node115' and w['start'] < end and a < w['end']]
    assert digest(blob[pos:pos+end-a]) == r['source_body_sha256']
    assert digest(read(a, end-a, '.text')) == r['target_body_sha256']
    assert r['relocation_qualified'] and r['source_length'] == end-a
    if a == BOX:
        assert [w['id'] for w in overlaps] == ['node115-p01axroute-2dd6b50']
        continue
    if i < 3:
        assert overlaps == existing[i-1:i]
        if overlaps:
            w, = overlaps
            assert w['id'] == f'{prefix}-{a:x}' and w['dependency'] == 'vendored-crates'
            assert w['source']['body_sha256'] == r['source_body_sha256']
            assert w['evidence'] == record and w['relocations']['pointer'] == ['records', i, 'relocations']
        added.append(dict(r, type='service', callee_sizes_differ=[]))
        continue
    current, = overlaps
    old = current.get('prior_candidate', current)
    assert old['id'] == f'node115-i3929-hse-{a:x}' and old['dependency'] == 'vendored-crates'
    assert old['evidence'].endswith('/RE-002-i3929-harness-same-extent-census/census.json')
    assert (old['start'], old['end'], old['target_body_sha256']) == (a, end, r['target_body_sha256'])
    assert not r['prior']['relocation_qualified']
    row = dict(old, source=dict(path=code, encoding='binary', offset=pos, length=end-a,
                               body_sha256=r['source_body_sha256']),
               evidence=record, label=names[a], source_kind=kind,
               boundary_basis='Full FDE, CFI, LSDA, distinct service and poll references, full ThinLTO STT_FUNC.',
               prior_candidate=old, relocations=dict(path=record, pointer=['records', i, 'relocations']))
    assert current in (old, row)
    rows.append(row)


class Image:
    def body(self, a):
        r, = [r for r in added if r['start'] == a]
        return read(a, r['end']-a, '.text')


if sys.argv[1:] == ['--apply']:
    assert str(p) == 'research/work-items/RE-002-axum-route-service'
    write_shard(HERE, plan, Image(), added)
    replace_windows(rows, evidence=pins)
else:
    assert not sys.argv[1:] and len(existing) == 2
    assert all(reg['evidence_sha256'][k] == v for k, v in pins.items())
    assert all(row in reg['windows'] for row in rows)
    print('Verified', [hex(a) for a in names if a != BOX])
