"""Compare the caller, proxy drop and both buffered CancelAll readers."""
import sys
from pathlib import Path
from check import R, image, DROP, HERE, is_drop


def check(folder):
    rows = R.read_objects(folder)
    (_, body, fields), = [r for r in rows if is_drop(r[0])]
    assert body == (HERE / 'bodies.bin').read_bytes()
    proxy, = [v for q, (k, v) in fields if k == 'symbol' and q['offset'] == 1462]
    assert image.operand(DROP, 1462) == 0x3b63e90 and 'Hip3StarProxyOperation' in proxy
    (_, x, ops), = [r for r in rows if r[0] == proxy]
    assert len(x) == 190 and R.compare(x, image.body(0x3b63e90), [q for q, _ in ops])['relocation_qualified']
    actual, = [what for q, what in ops if q["offset"] == 44]
    assert actual == ("table", [57, 57, 57, 65, 153, 84])
    assert R.refers(image, 0x3b63e90, 44, ('table', [57, 57, 57, 65, 153, 84]))
    print(hex(DROP), R.digest(body), 'proxy 0x3b63e90', len(x), R.digest(x))
    found = set()
    for name, b, ops in rows:
        if not any(k == 'strings' and any(b'Hip3StarProxyOperation::CancelAll'.hex() in y for y in v)
                   for _, (k, v) in ops):
            continue
        assert '14struct_variant' in name
        a, helper = {2259: (0x3b23f10, 0x398b7f0), 2763: (0x3af7480, 0x3988120)}[len(b)]
        found.add(a)
        result = R.compare(b, image.body(a), [q for q, _ in ops])
        assert result['relocation_qualified']
        print(hex(a), len(b), R.digest(b), result['raw_equal_bytes'], result['non_relocation_bytes'])
        literals = []
        hits = []
        for q, (k, v) in ops:
            p = q['offset']
            assert R.refers(image, a, p, (k, v)) is not False
            if k == 'bytes':
                literals.append(bytes.fromhex(v))
            if k == 'symbol' and '18deserialize_option' in v:
                assert image.operand(a, p) == helper
                hits.append(p)
                (_, y, edges), = [r for r in rows if r[0] == v]
                t = image.body(helper)
                equal = len(y) == len(t) and R.compare(y, t, [f for f, _ in edges])['relocation_qualified']
                print('option', p, hex(helper), len(y), len(t), equal)
                assert equal
        assert len(hits) == 2 and b'assets' in literals
        assert any(b'duplicate field' in l for l in literals) and not any(b'missing field' in l for l in literals)
    assert found == {0x3b23f10, 0x3af7480}


if __name__ == '__main__':
    assert R.digest(R.NODE.read_bytes()) == R.SHA
    print(R.SHA)
    check(Path(sys.argv[1]))
