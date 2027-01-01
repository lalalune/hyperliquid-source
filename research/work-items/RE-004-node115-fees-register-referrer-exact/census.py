"""RE-004 #3913. Compare the rebuilt code registration with node #115 and bind every relocation field."""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-004-fees-tracker-readers'))
from place import Compare, Node, Objects, ROOT, SHA256, sha  # noqa: E402

WORK = ROOT / 'work/register-referrer-exact'
VA = 0x3c193d0


def objects(run):
    return Objects((WORK / run / 'release/deps').glob('roots-*.rcgu.o.rcgu.o'))


def body_of(objs):
    o, = [o for o in objs.find('register_referrer::register::register_referrer') if o[3]['st_info']['type'] == 'STT_FUNC']
    return o


def constants(objs, o, rows, node):
    """The numeric constants have size-zero labels, so their bytes are read by the section's entry size."""
    got = {}
    for r in rows:
        c = objs.get(r['symbol'], o[4])
        if c is None or not r['symbol'].startswith('.LCPI'):
            continue
        sec = c[0].get_section(c[3]['st_shndx'])
        n, a = sec['sh_entsize'], c[3]['st_value']
        assert n in (8, 16) and a % n == 0
        b = sec.data()[a:a + n]
        assert b == node.read(r['destination'], n), (r['symbol'], hex(r['destination']))
        got[r['destination']] = b.hex()
    return got


def verify(run, node):
    objs = objects(run)
    o = body_of(objs)
    c = Compare(node, objs)
    rec = c.run(o, VA)
    assert rec['status'] == 'equal-after-placement' and rec['unwind'] == 'equal with call sites', rec
    return dict(
        rec,
        constants={hex(a): b for a, b in sorted(constants(objs, o, rec['relocations'], node).items())},
        callees=[{k: v for k, v in r.items() if k != 'relocations'} for a, r in sorted(c.code.items()) if a != VA],
        data=[d for _, d in sorted(c.data.items()) if d['size']],
    ), objs.body(o)[0]


def outside(body, rels, target):
    """Positions that differ outside the relocation fields."""
    mask = {i for r in rels for i in range(r['offset'], r['offset'] + 4)}
    return [i for i, (x, y) in enumerate(zip(body, target, strict=True)) if x != y and i not in mask]


def main():
    node = Node()
    print('node #115', SHA256)
    (rec, body), (rec2, body2) = verify('a', node), verify('b', node)
    assert body == body2 and rec == rec2, 'the two builds differ'
    rec['source_offset'] = 0
    rels, n = rec['relocations'], rec['size']
    target = node.read(VA, n)
    assert not outside(body, rels, target)
    fields = len(rels) * 4
    print(f'{VA:#x} {n} bytes, {rec["raw_equal"]} equal before placement, {len(rels)} fields, unwind {rec["unwind"]}, '
          f'{len(rec["constants"])} constants equal')
    for r in rec['callees']:
        print(f'  code {r["start"]:#x} {r["size"]} bytes: {r["status"]}'
              + (f' (object {r["object_size"]})' if r['status'] == 'extent-mismatch' else '')
              + (f' ({r["different_bytes_outside_fields"]} bytes)' if r['status'] == 'differs' else ''))
    for r in rec['data']:
        print(f'  data {r["start"]:#x} {r["size"]} bytes: {r["status"]} {r.get("text", "")[:60]!r}')
    # Every single-bit change outside a field is seen, and so are one-byte shifts.
    seen = 0
    for i in range(n * 8):
        bad = bytearray(body)
        bad[i // 8] ^= 1 << i % 8
        seen += bool(outside(bad, rels, target))
    assert seen == (n - fields) * 8
    assert all(outside(body, rels, node.read(VA + d, n)) for d in (-1, 1))
    print(f'bit flips: {seen} of {seen} outside the fields rejected, both one-byte shifts rejected')
    objs = objects('control')
    other = objs.body(body_of(objs))[0]
    diff = len(outside(other, rels, target)) if len(other) == n else None
    assert diff != 0
    print('control (places left reset instead of the period): ' + (f'{diff} bytes differ' if diff else f'{len(other)} bytes long'))
    doc = dict(target_sha256=SHA256, records=[rec])
    for name, data in (('bodies.bin', body), ('census.json', (json.dumps(doc, indent=1, sort_keys=True) + '\n').encode())):
        if '--write' in sys.argv:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data, name
    print('bodies.bin', sha(body))


if __name__ == '__main__':
    main()
