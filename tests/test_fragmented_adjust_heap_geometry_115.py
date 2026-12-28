"""adjust_heap must refuse heap geometry outside the entries."""
import sys
sys.path.insert(0, "tools")
import fragmented_range_tombstones_115 as m

E = [(9, 0), (5, 0), (7, 0), (1, 0)]

def refused(label, fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError(label)

for hole, length in ((-1, 4), (0, 0), (0, -1), (0, 99), (4, 4),
                     (True, 4), (0, True), (0.0, 4)):
    refused("hole=%r length=%r" % (hole, length),
            lambda h=hole, n=length: m.adjust_heap(list(E), h, n, (3, 0)))
refused("str entries", lambda: m.adjust_heap("abcd", 0, 1, (3, 0)))
refused("bad value", lambda: m.adjust_heap(list(E), 0, 1, (3,)))
assert m.adjust_heap(list(E), 0, len(E), E[0])[0] == (9, 0)
# Entries past length stay unread and untouched.
assert m.adjust_heap([(9, 0), "junk"], 0, 1, (9, 0)) == [(9, 0), "junk"]
print("ok")
