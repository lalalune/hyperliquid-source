"""Regression tests for OptionsVector.grow() clamping to MAX_CAPACITY in
tools/composite_env_wrapper_115.py.

Binary evidence (`grow-6099790.objdump.txt`):
- 0x60997d6..0x60997e3: throws std::length_error (0x6099c4f) only when
  current capacity equals MAX_CAPACITY (0x2aaaaaaaaaaaaaa).
- 0x6099c00..0x6099c0d: `cmp %rax, %rcx; cmovbe %rcx, %rax` clamps
  doubled capacity above MAX_CAPACITY to MAX_CAPACITY instead of throwing
  (and 0x6099950 clamps u64 doubling wrap to 0x7fffffffffffffe0 =
  MAX_CAPACITY * 0x30).
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from composite_env_wrapper_115 import OptionsVector  # noqa: E402


class OptionsVectorGrowClampTests(unittest.TestCase):
    def test_grow_clamps_when_doubling_exceeds_max_capacity(self):
        half_plus_one = (OptionsVector.MAX_CAPACITY // 2) + 1
        vec = OptionsVector()
        vec.capacity = half_plus_one
        new_cap = vec.grow()
        self.assertEqual(new_cap, OptionsVector.MAX_CAPACITY)
        self.assertEqual(vec.capacity, OptionsVector.MAX_CAPACITY)
        self.assertTrue(vec.buffer_freed)

    def test_grow_from_max_minus_one_clamps_to_max(self):
        vec = OptionsVector()
        vec.capacity = OptionsVector.MAX_CAPACITY - 1
        new_cap = vec.grow()
        self.assertEqual(new_cap, OptionsVector.MAX_CAPACITY)
        self.assertEqual(vec.capacity, OptionsVector.MAX_CAPACITY)

    def test_grow_at_max_capacity_still_raises(self):
        vec = OptionsVector()
        vec.capacity = OptionsVector.MAX_CAPACITY
        with self.assertRaises(OverflowError):
            vec.grow()


if __name__ == "__main__":
    unittest.main()
