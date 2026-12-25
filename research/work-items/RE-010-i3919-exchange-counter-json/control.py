"""Negative build with the original field-wise DateTime default."""
from pathlib import Path
import sys

from check import CASES, NAMES, SHA, census, require, sha


def baseline(prefix):
    t = census.Target()
    print('Unmodified JSON harness against Linux x86-64 node #115', SHA)
    for i, variant in enumerate(['first', 'second']):
        directory = Path(prefix + '-' + variant)
        path, = directory.glob('build/x86*/release/deps/*bin-*.fam_a_decode-*cgu.00.rcgu.o.rcgu.o')
        obj = census.Obj(path)
        for j, name in enumerate(NAMES):
            start, length = CASES[2*i+j][4:6]
            fn, = [f for f in obj.funcs if name in f[0] and '18deserialize_struct' in f[0]]
            b = fn[1]
            print(hex(start), name, 'target', length, 'source', len(b), sha(b))
            if len(b) == length:
                target = t.read(start, length)
                rows = census.rows_for(fn)
                require(not census.byte_progress.compare(b, target, rows)['relocation_qualified'], 'unexpected match')
                mask = {r['offset']+k for r in rows for k in range(4)}
                diff = [x for x, (u, v) in enumerate(zip(target, b)) if u != v and x not in mask]
                print('unmasked differences', len(diff), 'first', hex(diff[0]))


if __name__ == '__main__':
    baseline(sys.argv[1])
