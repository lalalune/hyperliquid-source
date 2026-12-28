"""adjust_heap must refuse heap geometry outside the container."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tools.sort_pipeline_53470_115 import SsoList, adjust_heap

key = lambda a: a
tie = lambda a, b: 0

for first, hole, length in ((1, -1, 3), (0, 0, 0), (0, 0, -1),
                            (0, 0, 99), (-1, 1, 3), (0, True, 3),
                            (0, 0, True)):
    c = SsoList([9, 5, 7, 1])
    try:
        adjust_heap(c, first, hole, length, 3, key, tie)
    except ValueError:
        assert c.data == [9, 5, 7, 1], (first, hole, length, c.data)
    else:
        raise AssertionError((first, hole, length, c.data))
c = SsoList([9, 1, 8, 2, 7, 3, 6])
adjust_heap(c, 0, 0, len(c.data), c.slot(0), lambda a: a, tie)
assert c.slot(0) == 9 and sorted(c.data) == [1, 2, 3, 6, 7, 8, 9]
print("ok")
