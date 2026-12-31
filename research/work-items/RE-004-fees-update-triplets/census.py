"""RE-004 #3913. Verify the per-user fee update selection against two rebuilt object sets."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-tracker-readers'))
from place import Compare, Node, Objects, ROOT, SHA256, label, sha  # noqa: E402

WORK = ROOT / 'work/fees-update-triplets'
WINDOW_PREFIX = 'node115-fees-update-triplets-'
ROOTS = [
    dict(va=va, harness='update', parts=('::fee_updates',), note=note, component='fees')
    for va, note in (
        (0x2beafb0, 'fee updates of a user and its sub-accounts, first copy'),
        (0x54c2af0, 'fee updates of a user and its sub-accounts, second copy'),
        (0x54c4510, 'fee updates of a user and its sub-accounts, wider exchange state'),
    )
]
TWINS = {0x2beafb0: [0x2beafb0, 0x54c2af0], 0x54c2af0: [0x2beafb0, 0x54c2af0], 0x54c4510: [0x54c4510]}


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path + '/bodies.bin', path + '/census.json'
    rows = []
    for i, (r, root) in enumerate(zip(records, ROOTS, strict=True)):
        assert r['status'] == 'equal-after-placement' and r['start'] == root['va']
        row = dict(
            id=WINDOW_PREFIX + format(r['start'], 'x'), label=f'{root["note"]} ({r["start"]:#x})', component=root['component'],
            target='node115', start=r['start'], end=r['start'] + r['size'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=r['size'],
                        body_sha256=r['source_body_sha256']),
            source_kind='first-party model rebuild (l1/src/exchange.rs; names inferred)',
            boundary_basis='Complete node #115 .text FDE; rustc 1.95.0 ThinLTO function with equal unwind program',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations']))
        if 'dependency' in root:
            row['dependency'] = root['dependency']
        rows.append(row)
    return dict(windows=rows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def candidates(root, run, node):
    """Every compiled body of the wanted name whose length is the target's."""
    # The binary crate's own units and the imported units of the other crates, both after ThinLTO.
    objs = Objects((WORK / f'{root["harness"]}-{run}/release/deps').glob('node-*.rcgu.o'))
    got = {}
    for o in objs.find(*root['parts'], size=node.size(root['va'])):
        got.setdefault((label(o), sha(objs.body(o)[0])), o)
    return objs, list(got.values())


def masked(body, rels, node, va):
    mask = {i for r in rels for i in range(r[0], r[0] + 4)}
    t = node.read(va, len(body))
    return sum(body[i] != t[i] for i in range(len(body)) if i not in mask)


def verify(root, run, node):
    objs, found = candidates(root, run, node)
    good = [o for o in found if not masked(*objs.body(o), node, root['va'])]
    o, = good
    c = Compare(node, objs)
    rec = c.run(o, root['va'])
    assert rec['status'] == 'equal-after-placement' and rec['unwind'] == 'equal with call sites', rec
    rec = dict(rec, callees=[{k: v for k, v in r.items() if k != 'relocations'}
                             for a, r in sorted(c.code.items()) if a != root['va']],
               data=[d for _, d in sorted(c.data.items())])
    return rec, objs.body(o)[0]


def main():
    node = Node()
    print('node #115', SHA256)
    blob, records = b'', []
    for root in ROOTS:
        va = root['va']
        (rec, body), (rec2, body2) = (verify(root, run, node) for run in 'ab')
        assert body == body2 and rec == rec2, 'the two builds differ'
        n = rec['size']
        rec['source_offset'] = len(blob)
        rec['end'] = va + n
        blob += body
        records.append(rec)
        mask = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + 4)}
        twins = [s for s in node.starts if node.size(s) == n
                 and all(x == y for i, (x, y) in enumerate(zip(body, node.read(s, n))) if i not in mask)]
        assert twins == TWINS[va], [hex(t) for t in twins]
        for shift in (-1, 1):
            t = node.read(va + shift, n)
            assert any(body[i] != t[i] for i in range(n) if i not in mask)
        print(f'{va:#x} {n} bytes, {rec["raw_equal"]} equal before placement, {len(rec["relocations"])} fields, '
              f'unwind {rec["unwind"]}, functions of this shape: {[hex(t) for t in twins]}')
        for r in rec['callees']:
            print(f'  code {r["start"]:#x} {r["size"]} bytes: {r["status"]}'
                  + (f' (object {r["object_size"]})' if r['status'] == 'extent-mismatch' else '')
                  + (f' ({r["different_bytes_outside_fields"]} bytes)' if r['status'] == 'differs' else ''))
        for r in rec['data']:
            print(f'  data {r["start"]:#x} {r["size"]} bytes: {r["status"]} {r.get("text", "")[:60]!r}')
        objs, found = candidates(root, 'control', node)
        diff = [masked(*objs.body(o), node, va) for o in found]
        assert 0 not in diff
        print(f'control {va:#x}: '
              + (f'same length, {min(diff)} other bytes differ' if diff else 'no body of this length'))
    doc = dict(target_sha256=SHA256, records=records)
    for name, data in (('bodies.bin', blob), ('census.json', (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode())):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
    print('bodies.bin', sha(blob))


if __name__ == '__main__':
    main()
