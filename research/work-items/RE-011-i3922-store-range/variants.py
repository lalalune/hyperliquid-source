"""Challenge the comparison independently of the committed evidence."""
from copy import deepcopy
from pathlib import Path
import tempfile

import verify as v


def reject(source, reason):
    try:
        v.validate(source)
    except ValueError as exc:
        v.check(str(exc) == reason, str(exc))
        print('Rejected', reason)
        return
    raise AssertionError('unexpected qualification')


def main():
    with tempfile.TemporaryDirectory() as td:
        target = Path(td)
        for setting, size in [(None, 1623), ('-Cllvm-args=-tail-dup-size=3', 1656)]:
            code, fields, *_ = v.build(v.HERE / 'harness', target, setting)
            ref = (v.HERE / 'bodies.bin').read_bytes()
            mask = {r['offset']+i for r in fields for i in range(4)}
            first = next(i for i, (x, y) in enumerate(zip(code, ref)) if x != y and i not in mask)
            print(setting or 'default', len(code), 'B, first non-field difference', hex(first))
            v.check(len(code) == size != len(ref), 'unexpected variant extent')
            # Keep dependencies cached, isolate objects from distinct rustc invocations.
            for path in sorted((target / "release/deps").glob("mybin-*.mybin*.rcgu.o")):
                path.rename(target / path.name)
        clean = v.build(v.HERE / 'harness', target)
        v.validate(clean)
        code, fields, names, _, lsda = clean
        reject((bytes([code[0] ^ 1]) + code[1:], *clean[1:]), 'difference outside relocations')
        reject((*clean[:-1], lsda[:-2]), 'LSDA')
        altered = deepcopy(clean)
        altered[2][5] = 'split_memcpy'
        reject(altered, 'not one-to-one')
        for index, reason in [(0, 'jump tables'), (6, 'literal or Location'), (8, 'format literal'),
                              (10, 'literal or Location')]:
            altered = deepcopy(clean)
            data = altered[3]
            key = names[index]
            if index == 0:
                data[key][0], data[key][1] = data[key][1], data[key][0]
            elif index == 8:
                data[key] = '00' + data[key][2:]
            else:
                data[key][0] += 'x'
            reject(altered, reason)


if __name__ == '__main__':
    main()
