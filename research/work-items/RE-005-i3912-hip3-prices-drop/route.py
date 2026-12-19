"""Follow the actual #115 Hip3 visitor call edges and check each rebuild separately."""
from collections import defaultdict
from pathlib import Path
import sys

from check import R, image

VISITOR = 0x3664f90
CAP = [(793, 0x3a9e110), (81, 0x395fd10), (183, 0x378a830),
       (196, 0x3b7d420), (469, 0x39891d0)]
FUNDING = [(521, 0x3aa3460), (81, 0x3957540), (182, 0x37930e0), (246, 0x3b7c4e0)]


def follow(folder, edges):
    rows = R.read_objects(folder)
    objects = defaultdict(list)
    for r in rows:
        objects[r[0]].append(r)
    current, = [r for r in rows if 'Hip3DeployAction' in r[0] and '10visit_enum' in r[0]
                and len(r[1]) == len(image.body(VISITOR))]
    a, results = VISITOR, []
    for offset, dest in edges + [(None, None)]:
        s, b, ops = current
        t = image.body(a)
        diff = None if len(t) != len(b) else len(R.compare(b, t, [q for q, _ in ops])['non_relocation_difference_offsets'])
        print(hex(a), R.short(s)[-44:], len(b), len(t), 'fixed differences', diff, R.digest(b))
        results.append((len(b), len(t), diff))
        if offset is None or diff is None:
            break
        # At an equal-size mismatch, only follow the common direct call instruction.
        q, = [v for f, (kind, v) in ops if kind == 'symbol' and f['kind'] == 4 and f['offset'] == offset]
        assert t[offset-1] == b[offset-1] == 0xe8 and image.operand(a, offset) == dest
        current, = objects[q]
        a = dest
    return results


if __name__ == '__main__':
    assert R.digest(R.NODE.read_bytes()) == R.SHA
    print(R.SHA)
    baseline, prices, wrapped = map(Path, sys.argv[1:])
    for folder in (baseline, prices, wrapped):
        print(folder)
        cap, funding = follow(folder, CAP), follow(folder, FUNDING)
        assert cap[:2] == [(1902, 1902, 0), (396, 396, 0)]
        if folder == baseline:
            assert cap[2:] == [(1874, 1895, None)]
        else:
            assert cap[2:5] == [(1895, 1895, 0), (565, 565, 183), (799, 799, 0)]
            assert cap[5] == ((333, 333, 0) if folder == wrapped else (159, 333, None))
        assert funding[:4] == [(1902, 1902, 0), (396, 396, 0), (1499, 1499, 0), (678, 678, 47)]
        assert funding[4] == ((1066, 932, None) if folder == prices else (932, 932, 0))
        if folder == wrapped:
            from check import DROP, HERE, is_drop
            (_, b, ops), = [r for r in R.read_objects(folder) if is_drop(r[0])]
            assert b == (HERE / 'bodies.bin').read_bytes()
            assert R.compare(b, image.body(DROP), [q for q, _ in ops])['relocation_qualified']
            print('same drop body', R.digest(b))
