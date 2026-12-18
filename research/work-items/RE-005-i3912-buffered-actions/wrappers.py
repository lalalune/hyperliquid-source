"""Check the alternative wrapper choices against the same two #115 readers."""
from pathlib import Path
import sys

from check import R, image, reader


def compare(folder, amount):
    rows = R.read_objects(folder)
    for a in (0x39d4d90, 0x3a33170):
        _, body, ops = reader(rows, a)
        print(folder, hex(a), len(body), R.digest(body))
        if amount and a == 0x39d4d90:
            assert len(body) == 4787 and len(image.body(a)) == 4663
            continue
        assert R.compare(body, image.body(a), [q for q, _ in ops])['relocation_qualified']
        hits = []
        for field, (kind, sym) in ops:
            if kind != 'symbol' or 'deserialize_newtype_struct' not in sym:
                continue
            target = image.operand(a, field['offset'])
            (x, rel), = [(x, rel) for name, x, rel in rows if name == sym]
            t = image.body(target)
            equal = len(x) == len(t) and R.compare(x, t, [q for q, _ in rel])['relocation_qualified']
            print('operand', field['offset'], hex(target), len(x), len(t), equal, R.digest(x))
            if target == 0x3a9d990:
                assert equal and len(x) == 237
                hits.append(field['offset'])
            elif target == 0x3a9c8b0:
                assert (len(x), len(t)) == (400, 344)
            else:
                assert target == 0x3a9f2e0 and equal
        assert hits == ([752, 1820] if a == 0x39d4d90 else [1579, 3693])


if __name__ == '__main__':
    assert R.digest(R.NODE.read_bytes()) == R.SHA
    print(R.SHA)
    compare(Path(sys.argv[1]), False)
    compare(Path(sys.argv[2]), True)
