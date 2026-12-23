"""Replay the five-field negative control against both vector visitors."""
import sys
from pathlib import Path

from verify import CASES, SHA, census, require, sha


def main(prefix):
    t = census.Target()
    print('Unmodified vector probe, Linux x86-64 node #115', SHA)
    for variant, suffix in enumerate(('-first', '-second')):
        start = CASES[variant][5]
        target = t.read(start, 560)
        candidates = []
        for path in Path(prefix+suffix).glob('build/x86*/release/deps/*bin-*.fam_a_decode-*.rcgu.o.rcgu.o'):
            if b'7ClsItem' not in path.read_bytes():
                continue
            for f in census.Obj(path).funcs:
                if '7ClsItem' in f[0] and len(f[1]) == 560:
                    candidates.append(f)
        fn, = candidates
        b = fn[1]
        masked = {x+j for x, _, _, _ in fn[2] for j in range(4)}
        diffs = [(hex(i), old, new) for i, (old, new) in enumerate(zip(b, target))
                 if i not in masked and old != new]
        require(diffs == [('0xa6', 7, 13), ('0xac', 5, 19)], 'name and field count')
        require(not census.byte_progress.compare(b, target, census.rows_for(fn))['relocation_qualified'],
                'old projection accepted')
        print(hex(start), sha(b), diffs)


if __name__ == '__main__':
    main(sys.argv[1])
