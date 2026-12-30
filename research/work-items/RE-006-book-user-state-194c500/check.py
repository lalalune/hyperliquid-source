"""Check the masks, the two market assignments and all six length boundaries."""
from collections import Counter
import json
import struct

from link import HERE, SPOT, inputs, links
from paths import relative

def check():
    image = links.BASE.WITNESS.Image()
    symbols, windows = inputs()
    document = json.loads((HERE/'comparison.json').read_text(encoding="utf-8"))
    data = (HERE/'placed.bin').read_bytes()
    print(document['target']['sha256'])
    assert links.digest(image.data) == document['target']['sha256']
    assert len({r['source_body_sha256'] for r in document['records']}) == 6
    assert len({r['unlinked_sha256'] for r in document['records']}) == 1
    masks = Counter()
    for w, row, rec in zip(windows, symbols['windows'], document['records'], strict=True):
        a, end = rec['start'], rec['end']
        assert (a, end) in image.extents and (a, end) == (w['start'], w['end'])
        target = image.body(a, end)
        offset = rec['source_offset']
        body = data[offset:offset+len(target)]
        left = rec['relocations']
        placed = {r['offset']:r['destination'] for r in rec['placed']}
        fields = {r['offset']:r for r in row['fields']}
        assert len(placed) + len(left) == len(fields) == 90
        assert set(placed) | {r['offset'] for r in left} == fields.keys()
        for r in left:
            f = fields[r['offset']]
            assert all(f[k] == r[k] for k in ('offset', 'kind', 'addend'))
            masks[r['kind']] += 1
        for i, dest in placed.items():
            assert relative(image, a+i) == dest
            assert struct.unpack_from('<i', body, i)[0] == dest - a - i - 4
        assert links.compare(body, target, left)['relocation_qualified']
        for n in (0, len(target)-1, 0xc2, 0xa1, 0x1705):
            bad = bytearray(body)
            bad[n] ^= 1
            assert not links.compare(bad, target, left)['relocation_qualified']
        for bad in (body[:-1], body+b'\0'):
            try:
                links.compare(bad, target, left)
            except ValueError as err:
                assert 'extent' in str(err)
            else:
                raise AssertionError('length accepted')
        other = next(v for v in windows if (v['start'] in SPOT) != (a in SPOT))
        wrong = relative(image, other['start']+0xc2)
        bad = bytearray(body)
        struct.pack_into('<i', bad, 0xc2, wrong - a - 0xc6)
        assert not links.compare(bad, target, left)['relocation_qualified']
        print(hex(a), hex(end), rec['raw_equal_bytes'], len(placed), 'placed', len(left), 'masked',
              'map calls', *[hex(relative(image, a+i)) for i in (0x2fa,0x3f9,0x13e4)])
        assert relative(image, a+0x2fa) == relative(image, a+0x13e4) != relative(image, a+0x3f9)
    print('remaining relocation kinds', dict(sorted(masks.items())))
    print('rejected 30 single-bit changes, 12 length changes and 6 market swaps')

if __name__ == '__main__':
    check()
