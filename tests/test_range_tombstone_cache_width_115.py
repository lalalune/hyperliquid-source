"""Native-width regression tests for tools/range_tombstone_cache_115.py.

The cpuid max leaf is eax (dword), the atomicity selector at
0x64ed290 is a flag byte, and CountedBase packs use/weak as the
low/high dwords of one qword. Wide spellings of those fields must
wrap at their native width. Run:
    python3 tests/test_range_tombstone_cache_width_115.py
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "tools")))

from range_tombstone_cache_115 import CountedBase, atomic_rmw, cpuid_logical_count


class NativeWidthTest(unittest.TestCase):
    def test_cpuid_max_leaf_is_eax_dword(self):
        self.assertEqual(cpuid_logical_count(1 << 32, 0x08000000), -1)
        self.assertEqual(cpuid_logical_count(-(1 << 32), 0x08000000), -1)
        # In-width controls unchanged.
        self.assertEqual(cpuid_logical_count(0, 0x08000000), -1)
        self.assertEqual(cpuid_logical_count(1, 0x08000000), 8)
        self.assertEqual(cpuid_logical_count((1 << 32) + 1, 0x08000000), 8)

    def test_atomic_flag_is_a_byte(self):
        self.assertIs(atomic_rmw(0x100), True)
        self.assertIs(atomic_rmw(-0x100), True)
        self.assertIs(atomic_rmw(0x101), False)
        # In-width controls unchanged.
        self.assertIs(atomic_rmw(0), True)
        self.assertIs(atomic_rmw(1), False)
        self.assertIs(atomic_rmw(0xFF), False)

    def test_counted_base_weak_is_high_dword(self):
        self.assertEqual(CountedBase(use=1, weak=1 + (1 << 32)).packed(),
                         0x100000001)
        self.assertEqual(CountedBase(use=1 + (1 << 32), weak=2).packed(),
                         0x200000001)
        # The wrapped fresh block takes the release fast path.
        cb = CountedBase(use=1, weak=1 + (1 << 32))
        self.assertIs(cb.release(), True)
        self.assertEqual(cb.use, 0)
        # In-width controls unchanged.
        self.assertEqual(CountedBase().packed(), 0x100000001)
        self.assertEqual(CountedBase(use=3, weak=1).packed(), 0x100000003)


if __name__ == "__main__":
    unittest.main()
