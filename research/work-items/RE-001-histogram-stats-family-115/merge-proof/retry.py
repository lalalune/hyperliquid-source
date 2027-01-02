"""Run with the reviewed model directory as argv[1], in an isolated interpreter."""
import sys

sys.path.insert(0, sys.argv[1])
from histogram_stats_115 import Histogram


def sample(*values):
    h = Histogram()
    for value in values:
        h.add(value)
    return h


def state(h):
    return h.min, h.max, h.count, h.sum, h.sum_sq, tuple(h.buckets)


def sparse(h):
    return [(i, n) for i, n in enumerate(h.buckets) if n]


# 1 and UINT64_MAX land at the two ends. Their qword sum is 0, sumSq is 2.
top = (1 << 64) - 1
expected = [0] * 109
expected[0] = expected[5] = expected[108] = 1
clean = (1, top, 3, 10, 102, tuple(expected))

for side, length in [('name', 109), ('name', 5), ('src', 5), ('src', 108), ('src', 110),
                     ('dst', 108), ('dst', 110)]:
    dst, src = sample(10), sample(20)
    alias = dst.buckets
    damaged = dst if side == 'dst' else src
    original = damaged.buckets.copy()
    damaged.buckets[:] = (original + [7])[:length]
    if side == 'name':
        src.name = lambda: 'Different'
    before = state(dst)
    try:
        outcome = str(dst.merge(src))
    except (IndexError, ValueError) as exc:
        outcome = type(exc).__name__
    print(side, length, outcome, 'unchanged', state(dst) == before,
          'fields', state(dst)[:5], 'len', len(dst.buckets), 'bins', sparse(dst))
    if side == 'name' or sys.argv[2] == 'review':
        if not (outcome == ('False' if side == 'name' else 'ValueError')):
            raise AssertionError()
        if not (state(dst) == before):
            raise AssertionError()
    else:
        if not (outcome == ('IndexError' if length < 109 else 'True')):
            raise AssertionError()
        if not (state(dst)[:5] == (10, 20, 2, 30, 500)):
            raise AssertionError()
    # Restore only the injected tail before retrying. Never reset scalars.
    if side == 'dst':
        dst.buckets[108:] = original[108:]
    if not (dst.merge(sample(1, top)) is True):
        raise AssertionError()
    if not (dst.buckets is alias):
        raise AssertionError()
    print('retry', state(dst)[:5], sparse(dst), 'clean', state(dst) == clean)
    if not ((state(dst) == clean) == (side == 'name' or sys.argv[2] == 'review')):
        raise AssertionError()
