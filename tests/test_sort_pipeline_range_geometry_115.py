"""Sort-pipeline ranges/depth must refuse bad geometry pre-store."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.sort_pipeline_53470_115 import (
    SsoList, depth_limit, heapsort, insertion_sort, introsort_loop,
    median_to_first, partition, unguarded_linear_insert)

key = lambda a: a
tie = lambda a, b: 0
BASE = [9, 5, 7, 1]

def refused(label, fn, data=BASE):
    c = SsoList(list(data))
    try:
        fn(c)
    except ValueError:
        assert c.data == list(data), (label, c.data)
        return
    raise AssertionError((label, c.data))

for lo, hi in ((2, 1), (-1, 3), (0, 99), (True, 3), (0, 3.0)):
    refused("heapsort %r %r" % (lo, hi),
            lambda c, a=lo, b=hi: heapsort(c, a, b, key, tie))
    refused("insertion %r %r" % (lo, hi),
            lambda c, a=lo, b=hi: insertion_sort(c, a, b, key, tie))
big = list(range(50, 0, -1))
refused("introsort negative depth",
        lambda c: introsort_loop(c, 0, 50, -1, key, tie), big)
refused("introsort bool depth",
        lambda c: introsort_loop(c, 0, 50, True, key, tie), big)
refused("introsort inverted",
        lambda c: introsort_loop(c, 40, 10, 2, key, tie), big)
refused("median small", lambda c: median_to_first(c, 0, 3, key, tie))
refused("partition empty", lambda c: partition(c, 2, 2, key, tie))
refused("unguarded past end",
        lambda c: unguarded_linear_insert(c, 99, key, tie))
c = SsoList(list(big))
introsort_loop(c, 0, 50, depth_limit(50), key, tie)
insertion_sort(c, 0, 50, key, tie)
assert c.data == sorted(big)
c = SsoList(list(BASE))
heapsort(c, 0, 4, key, tie)
assert c.data == sorted(BASE)
print("ok")
