"""RE-004 #3913. Verify the FReferrerState writer at 0x273ab80 against two rebuilt object sets."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from place import Compare, Node, Objects, ROOT, SHA256, label, sha  # noqa: E402

WORK = ROOT / 'work/fees-referrer-stage'
WINDOW_PREFIX = 'node115-fees-referrer-stage-'
ROOTS = [(0x273ab80, ('app::FReferrerState>::serialize',), 'FReferrerState')]
NOTE = 'fees pretty JSON writer of FReferrerState (stage/data adjacently tagged enum)'


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    data, evidence = path + '/bodies.bin', path + '/census.json'
    rows = []
    for i, r in enumerate(records):
        assert r['status'] == 'equal-after-placement'
        rows.append(dict(
            id=WINDOW_PREFIX + format(r['start'], 'x'), label=f'{NOTE} ({r["start"]:#x})', component='fees',
            target='node115', start=r['start'], end=r['start'] + r['size'], target_body_sha256=r['target_body_sha256'],
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=r['size'],
                        body_sha256=r['source_body_sha256']),
            source_kind='first-party model rebuild (serde derive; names from #115 strings)',
            boundary_basis='Complete node #115 .text FDE; rustc 1.95.0 ThinLTO function with equal unwind program',
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=rows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def objects(run):
    return Objects((WORK / run / 'release/deps').glob('app-*.rcgu.o'))


def pick(objs, node, va, parts):
    got = [o for o in objs.find(*parts) if '__AdjacentlyTagged' not in label(o)]
    o, = got
    return o


def verify(run, node):
    objs = objects(run)
    out = []
    for va, parts, _ in ROOTS:
        c = Compare(node, objs)
        o = pick(objs, node, va, parts)
        rec = c.run(o, va)
        assert rec['status'] == 'equal-after-placement', rec
        assert rec['unwind'].startswith('equal')
        rec = dict(rec, callees=[{k: v for k, v in r.items() if k != 'relocations'}
                                 for a, r in sorted(c.code.items()) if a != va],
                   data=[d for _, d in sorted(c.data.items())])
        out.append((rec, objs.body(o)[0], c))
    return out


def main():
    node = Node()
    print('node #115', SHA256)
    a, b = verify('a', node), verify('b', node)
    blob, records = b'', []
    for (rec, body, c), (rec2, body2, _) in zip(a, b, strict=True):
        assert body == body2 and rec == rec2, 'the two builds differ'
        va, n = rec['start'], rec['size']
        rec['source_offset'] = len(blob)
        blob += body
        records.append(rec)
        mask = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + 4)}
        twins = [s for s in node.starts if node.size(s) == n
                 and all(x == y for i, (x, y) in enumerate(zip(body, node.read(s, n))) if i not in mask)]
        assert twins == [va], [hex(t) for t in twins]
        for shift in (-1, 1):
            t = node.read(va + shift, n)
            assert any(body[i] != t[i] for i in range(n) if i not in mask)
        print(f'{va:#x} {n} bytes, {rec["raw_equal"]} equal before placement, {len(rec["relocations"])} fields, '
              f'unwind {rec["unwind"]}, no other function has this shape')
        for r in rec['callees']:
            print(f'  callee {r["start"]:#x} {r["size"]} bytes: {r["status"]}'
                  + (f' (object {r["object_size"]})' if r['status'] == 'extent-mismatch' else ''))
        for r in rec['data']:
            print(f'  data {r["start"]:#x} {r["size"]} bytes: {r["status"]} {r.get("text", "")[:60]!r}')
    objs = objects('control')
    for va, parts, name in ROOTS:
        bad = pick(objs, node, va, parts)
        rec = Compare(node, objs).function(bad, va)
        assert rec['status'] != 'equal-after-placement'
        print(f'control {name}: {rec["object_size"]} bytes, {rec["status"]}')
    doc = dict(target_sha256=SHA256, records=records)
    for name, data in (('bodies.bin', blob), ('census.json', (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode())):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
    print('bodies.bin', sha(blob))


if __name__ == '__main__':
    main()
