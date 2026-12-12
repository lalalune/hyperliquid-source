"""Tests for the node #115 buffer growth model
(tools/buffer_grow_963a10_115.py, routine 0x5963a10, RE-001)."""
import unittest

from tools.buffer_grow_963a10_115 import (
    AllocFailure,
    Buffer,
    GrowthFailure,
    grow,
    min_capacity,
    new_capacity,
)


def ok_allocator(new_ptr=0x5000):
    def alloc(old_cap, old_ptr, cap, forwarded, elem_size):
        return (0, new_ptr, 0)

    return alloc


class TestMinCapacity(unittest.TestCase):
    def test_table_boundaries(self):
        self.assertEqual(min_capacity(1), 8)
        self.assertEqual(min_capacity(2), 4)
        self.assertEqual(min_capacity(3), 4)
        self.assertEqual(min_capacity(0x400), 4)
        self.assertEqual(min_capacity(0x401), 1)
        self.assertEqual(min_capacity(0x402), 1)
        self.assertEqual(min_capacity(1 << 32), 1)


class TestNewCapacity(unittest.TestCase):
    def test_zero_element_size_fails(self):
        with self.assertRaises(GrowthFailure):
            new_capacity(0, 0, 1, 0)

    def test_needed_overflow_fails(self):
        with self.assertRaises(GrowthFailure):
            new_capacity(0, (1 << 64) - 1, 1, 1)
        with self.assertRaises(GrowthFailure):
            new_capacity(0, 1 << 63, 1 << 63, 8)

    def test_needed_at_max_is_allowed(self):
        self.assertEqual(
            new_capacity(0, (1 << 64) - 1, 0, 1), (1 << 64) - 1)

    def test_byte_buffer_from_empty(self):
        # The JSON writers' case: capacity 0, length 0, one more
        # byte, element size 1: max(0, 1, 8) = 8.
        self.assertEqual(new_capacity(0, 0, 1, 1), 8)

    def test_doubling_wins(self):
        self.assertEqual(new_capacity(16, 16, 1, 1), 32)

    def test_needed_wins_over_doubling(self):
        self.assertEqual(new_capacity(4, 4, 100, 1), 104)

    def test_minimum_floor_wins(self):
        self.assertEqual(new_capacity(1, 1, 1, 1), 8)
        self.assertEqual(new_capacity(0, 0, 1, 2), 4)
        self.assertEqual(new_capacity(0, 0, 1, 0x401), 1)

    def test_arguments_read_at_qword_width(self):
        # capacity/length/additional/elem_size are qwords: bits
        # above bit 63 never reach the zero test, the overflow
        # test, or the minimum-capacity table.
        with self.assertRaises(GrowthFailure):
            new_capacity(0, 0, 1, 1 << 64)
        self.assertEqual(min_capacity((1 << 64) + 1), 8)
        self.assertEqual(new_capacity(0, 1 << 64, 1, 1), 8)
        self.assertEqual(new_capacity(0, 0, (1 << 64) + 100, 1), 100)
        with self.assertRaises(GrowthFailure):
            new_capacity(0, -1, 1, 1)

    def test_doubling_wraps_unchecked(self):
        # 2 * 2**63 wraps to 0 (bare lea); the max falls to the
        # other terms: length 5 + additional 1 = 6, floor 8.
        self.assertEqual(new_capacity(1 << 63, 5, 1, 1), 8)
        self.assertEqual(new_capacity((1 << 63) + 5, 0, 1, 1), 10)
        # The wrap is modular, not saturating: 2 * (2**64 - 1)
        # wraps to 2**64 - 2, which wins the max.
        self.assertEqual(
            new_capacity((1 << 64) - 1, 0, 0, 1), (1 << 64) - 2)


class TestGrow(unittest.TestCase):
    def test_success_stores_pointer_and_capacity(self):
        buf = Buffer(capacity=3, data_ptr=0x1000, length=3)
        seen = []

        def alloc(old_cap, old_ptr, cap, forwarded, elem_size):
            seen.append((old_cap, old_ptr, cap, forwarded, elem_size))
            return (0, 0x9000, 0xDEAD)

        out = grow(buf, 3, 1, 0x77, 1, alloc)
        self.assertEqual(out, 8)
        self.assertEqual(buf.capacity, 8)
        self.assertEqual(buf.data_ptr, 0x9000)
        # The allocator receives the old capacity, old pointer,
        # the computed capacity, the forwarded rcx (its r8
        # alignment) and the element size (its r9 width).
        self.assertEqual(seen, [(3, 0x1000, 8, 0x77, 1)])

    def test_length_field_never_touched(self):
        buf = Buffer(capacity=0, data_ptr=0, length=42)
        grow(buf, 0, 1, 1, 1, ok_allocator())
        self.assertEqual(buf.length, 42)

    def test_allocator_error_leaves_descriptor_unchanged(self):
        buf = Buffer(capacity=3, data_ptr=0x1000, length=3)

        def alloc(old_cap, old_ptr, cap, forwarded, elem_size):
            return (1, 0xAAAA, 0xBBBB)

        with self.assertRaises(AllocFailure) as ctx:
            grow(buf, 3, 1, 1, 1, alloc)
        self.assertEqual(ctx.exception.word1, 0xAAAA)
        self.assertEqual(ctx.exception.word2, 0xBBBB)
        self.assertEqual(buf.capacity, 3)
        self.assertEqual(buf.data_ptr, 0x1000)

    def test_non_one_tag_is_success(self):
        buf = Buffer(capacity=0, data_ptr=0)
        grow(buf, 0, 1, 1, 1, lambda c, p, n, f, e: (2, 0x1234, 0))
        self.assertEqual(buf.data_ptr, 0x1234)
        self.assertEqual(buf.capacity, 8)

    def test_tag_read_at_native_dword_width(self):
        # Tag dword at result +0x00: 0x1_00000001 has dword 1, so it
        # takes the allocator-error transfer and leaves buf unchanged;
        # 0x1_00000002 has dword 2, a success tag.
        buf = Buffer(capacity=8, data_ptr=0x1000)
        with self.assertRaises(AllocFailure):
            grow(buf, 8, 1, 0, 1, lambda *a: (0x1_00000001, 0x2000, 0))
        self.assertEqual(buf.capacity, 8)
        self.assertEqual(buf.data_ptr, 0x1000)
        grow(buf, 8, 1, 0, 1, lambda *a: (0x1_00000002, 0x2000, 0))
        self.assertEqual(buf.data_ptr, 0x2000)

    def test_allocator_call_carries_r9_element_width(self):
        # The callee 0x5963650 takes the element width in r9 and
        # the forwarded alignment in r8, both qwords: a grow with
        # element size 24 must hand the allocator width 24 (its
        # byte-size product is count * width), and bits above
        # bit 63 in either argument never reach the call.
        buf = Buffer(capacity=2, data_ptr=0x1000, length=2)
        seen = []

        def alloc(old_cap, old_ptr, cap, forwarded, elem_size):
            seen.append((old_cap, old_ptr, cap, forwarded, elem_size))
            return (0, 0x9000, 0)

        grow(buf, 2, 1, (1 << 64) + 8, 24, alloc)
        self.assertEqual(seen, [(2, 0x1000, 4, 8, 24)])

    def test_failures_happen_before_the_allocator(self):
        calls = []

        def alloc(*args):
            calls.append(args)
            return (0, 0, 0)

        with self.assertRaises(GrowthFailure):
            grow(Buffer(), 0, 1, 1, 0, alloc)
        with self.assertRaises(GrowthFailure):
            grow(Buffer(), (1 << 64) - 1, 1, 1, 1, alloc)
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
