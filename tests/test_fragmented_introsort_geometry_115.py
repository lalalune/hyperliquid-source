"""introsort_loop(_range) must refuse bad depth/range geometry."""
import sys
sys.path.insert(0, "tools")
import fragmented_range_tombstones_115 as m

E = [(9, 0), (5, 0), (7, 0), (1, 0)]
BIG = [(i, 0) for i in range(50, 0, -1)]

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

refused("negative depth", lambda: m.introsort_loop(list(BIG), -1))
refused("bool depth", lambda: m.introsort_loop(list(BIG), True))
refused("depth below -2", lambda: m.introsort_loop([], -3))
for first, last in ((-5, 3), (3, 1), (0, 99), (True, 3), (0, 3.0)):
    refused("first=%r last=%r" % (first, last),
            lambda a=first, b=last: m.introsort_loop_range(list(E), a, b, 1))
assert m.final_insertion_sort(
    m.introsort_loop(list(BIG), m.depth_limit(50))) == sorted(BIG)
assert m.introsort_loop([], -2) == []
assert m.introsort_loop_range(list(E), 1, 3, 0) == E
print("ok")
