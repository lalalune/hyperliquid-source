"""Dword-width tests for SharedPtr counts in
tools/fragmented_tombstone_construction_115.py (#115).

The use/weak counts at ctrl+0x8/+0xc are 32-bit words: the copy
bump is an `addl` and the packed release compare reads both
dwords. Wide spellings must wrap at 32 bits and bool/float/
int-subclass spellings must be refused, not alias a count.

Run from the repository root:
    python3 tests/test_fragmented_tombstone_construction_dword_115.py
"""

import sys

sys.path.insert(0, "tools")
import fragmented_tombstone_construction_115 as m

CHECKS = [0]


def check(cond, label):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("FAIL: " + label)


def raises(fn, label):
    try:
        fn()
    except ValueError:
        check(True, label)
        return
    check(False, label)


class CountSubclass(int):
    pass


fl = m.FragmentList(0x2000, 0x3000, [10])

# In-width behaviour is unchanged.
check(m.SharedPtr(fl, 0x5000, 1, 1).packed() == m.PACKED_COUNTS,
      "packed 1/1 unchanged")
check(m.SharedPtr(fl, 0x5000, 1, 1).release() == "dispose",
      "release 1/1 disposes")
check(m.SharedPtr(fl, 0x5000, 2, 1).release() == "decrement",
      "release 2/1 decrements")
check(m.SharedPtr(fl, 0x5000, 3, 1).copy().use_count == 4,
      "copy bumps 3 -> 4")
check(m.SharedPtr(None, None, 0, 0).release() == "noop",
      "null release is a no-op")

# Wide spellings read at dword width.
check(m.SharedPtr(fl, 0x5000, 0xFFFFFFFF, 1).copy().use_count == 0,
      "copy bump wraps 0xFFFFFFFF -> 0 (addl)")
check(m.SharedPtr(fl, 0x5000, 1, 0x100000001).packed()
      == m.PACKED_COUNTS,
      "wide weak_count reads as its low dword")
check(m.SharedPtr(fl, 0x5000, 0x100000001, 2).release() == "dispose",
      "wide use_count reads as 1 on release")
check(m.SharedPtr(fl, 0x5000, -1, 1).use_count == 0xFFFFFFFF,
      "negative count wraps to its dword")

# Non-exact spellings are refused at construction...
for bad in (True, False, 1.0, CountSubclass(1), "1", None):
    raises(lambda bad=bad: m.SharedPtr(fl, 0x5000, bad, 1),
           "bool/float/subclass use_count refused: %r" % (bad,))
    raises(lambda bad=bad: m.SharedPtr(fl, 0x5000, 1, bad),
           "bool/float/subclass weak_count refused: %r" % (bad,))

# ...and when mutated in after construction, at the read point.
sp = m.SharedPtr(fl, 0x5000, 2, 1)
sp.use_count = True
raises(sp.release, "mutated bool use_count refused on release")
raises(sp.copy, "mutated bool use_count refused on copy")
sp.use_count = 0x100000001
check(sp.release() == "dispose",
      "mutated wide use_count reads as 1 on release")
sp.weak_count = 1.0
raises(sp.packed, "mutated float weak_count refused on packed")

# The ctor List holder count inherits the dword wrap.
sp_max = m.SharedPtr(fl, 0x5000, 0xFFFFFFFF, 1)
it = m.ctor_list(sp_max, 0x1000, 42, "ub", 0)
check(it.holder_use_count == 0,
      "ctor List holder count wraps at dword width")

print("fragmented_tombstone_construction dword counts: %d checks PASS"
      % CHECKS[0])
