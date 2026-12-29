# SPDX-License-Identifier: MIT
import sys
from pathlib import Path
from struct import pack
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'empty-refresh'))
import empty as e
from empty import X, check


def probe(img, n, readers, cap, head, changes=None, trace=False):
    fragment = e.fragment
    base = X.HEAP_BASE + 0x40000 if cap else 8
    edges = []

    def run(m, start, stop):
        if start == e.COMPUTE:
            mem = m.memory
            mem.put_bytes(e.TABLE+0x1588, pack('<4Q', cap, base, head, 0))
            step = m.step

            def watch(ins):
                if ins.va == 0x2382fa0:
                    p = m.regs[X.RSI]
                    check(mem.read(p, 4), 2)
                    check(mem.bytes_at(p+8, 32), pack('<4Q', *([base]*4)))
                nxt = step(ins)
                if ins.va in (0x2382fba, 0x2382fcb, 0x2382fe5, 0x23831ba, 0x23831c0):
                    edges.append(nxt)
                    check(nxt, [0x2382fbc, 0x2382fcd, 0x23831b1, 0x23831c0, 0x23830a0][len(edges)-1])
                return nxt
            m.step = watch
        fragment(m, start, stop)

    with patch.object(e, 'fragment', run):
        result = e.trial(img, n, readers, changes, trace)
    check(len(edges), 5)
    return result


if __name__ == '__main__':
    img = e.target()
    e.bounds(img, [(e.COMPUTE, 0x2a588ce), (0x2382fa0, 0x2383651),
                   (e.UPDATE, 0x2a5c7e0), (e.DROP, 0x2329914), (0x2969340, 0x29698c1)])
    rows = [list(map(int, line.split())) for line in Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()]
    check([row[0] for row in rows], [1, 2, 6, 17, 32, 255])
    for n, changed, length, again in rows:
        for cap, head in [(0, 0), (1, 0), (7, 3), (64, 63)]:
            for readers in (0, 48):
                frees, count, repeat = probe(img, n, readers, cap, head,
                                             trace=(n, cap, readers) == (2, 7, 0))
                check((int(frees > 0), count, repeat), (changed, length, again))
                print('replace', n, cap, head, readers, frees, changed, length, again)
    for va, old, new in [(0x2382fcb, 0x75, 0x74), (0x2382fe6, 0x84, 0x85),
                         (0x23831bb, 0x85, 0x84), (0x23830ac, 8, 16),
                         (0x2a5c4b9, 16, 8)]:
        check(X.Machine(img).read_code(va, 1), bytes([old]))
        try:
            probe(img, 2, 0, 7, 3, {va: new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, exc)
        else:
            raise AssertionError('mutation passed')
