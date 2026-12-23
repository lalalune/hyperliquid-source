"""Tests for the node #115 buffer growth model
(tools/buffer_grow_963a10_115.py, routine 0x5963a10, RE-001)."""
import unittest

import tools.buffer_grow_963a10_115 as tool0145  # noqa: E402

from tools.buffer_grow_963a10_115 import (
    AllocFailure,
    Buffer,
    GrowthFailure,
    grow,
    grow_with_allocator,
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

    def test_zero_element_size_takes_failure_transfer(self):
        # Size 0 (including spellings that mask to 0 at qword
        # width) never reaches the table; it is the same
        # GrowthFailure new_capacity raises, not the 4 of the
        # < 0x401 arm.
        for size in (0, 1 << 64, -(1 << 64)):
            with self.assertRaises(GrowthFailure):
                min_capacity(size)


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


class TestReserveDispatch(unittest.TestCase):
    def test_preserved_callback_and_single_invocation_on_error(self):
        self.assertEqual(grow(Buffer(), 0, 1, 1, 1, lambda c, p, n, f: (0, 7, 0)), 8)
        calls = []

        def reject(*args):
            calls.append(args)
            raise TypeError("from the allocator")

        with self.assertRaisesRegex(TypeError, "from the allocator"):
            grow(Buffer(), 0, 1, 8, 24, reject)
        self.assertEqual(calls, [(0, 0, 4, 8, 24)])

    def test_guard_ignores_the_unwritten_last_word(self):
        # Either count * width carries or it exceeds 2**63 - align.
        for count, width in [(1 << 62, 4), (1 << 62, 2)]:
            for seed in [bytes(24), b"\xa5" * 24]:
                buf = Buffer(1, 0x4000, 73)
                with self.assertRaises(GrowthFailure) as ctx:
                    grow_with_allocator(buf, 0, count, 8, width,
                                        lambda *args: self.fail("allocator reached"), initial=seed)
                self.assertIs(type(ctx.exception), GrowthFailure)
                self.assertEqual((buf.capacity, buf.data_ptr, buf.length), (1, 0x4000, 73))

    def test_null_after_size_guard_reports_the_layout(self):
        buf = Buffer(2, 0x4000, 91)
        calls = []

        def reject(kind, args):
            calls.append((kind, args))
            return 0

        with self.assertRaises(AllocFailure) as ctx:
            grow_with_allocator(buf, 2, 3, 32, 96, reject, initial=b"\xff" * 24)
        self.assertEqual(calls, [("realloc_aligned", (0x4000, 480, 5))])
        self.assertEqual((ctx.exception.word1, ctx.exception.word2), (32, 480))
        self.assertEqual((buf.capacity, buf.data_ptr, buf.length), (2, 0x4000, 91))

    def test_width_alignment_and_all_four_leaf_calls(self):
        # Width and alignment arrive in distinct qwords. The allocator
        # sees byte counts, but the successful descriptor stores elements.
        for old, align, kind, args in [
            (0, 8, "alloc", (96,)),
            (0, 32, "alloc_aligned", (384, 5)),
            (3, 8, "realloc", (0x4000, 144)),
            (3, 32, "realloc_aligned", (0x4000, 576, 5)),
        ]:
            calls = []

            def allocate(which, values):
                calls.append((which, values))
                return (1 << 64) + 0x8000

            buf = Buffer(old + (1 << 64), 0x4000 + (1 << 64), 0xBD)
            out = grow_with_allocator(buf, old, 1, align + (1 << 64), 3 * align + (1 << 64), allocate)
            self.assertEqual(calls, [(kind, args)])
            self.assertEqual(out, 6 if old else 4)
            self.assertEqual((buf.capacity, buf.data_ptr, buf.length), (out, 0x8000, 0xBD))

    def test_last_accepted_product_and_first_rejected_product(self):
        limit = (1 << 63) - 16
        for diff in (0, 1):
            buf = Buffer()
            seen = []

            def allocate(kind, args):
                seen.append((kind, args))
                return 0x1000

            if diff:
                with self.assertRaises(GrowthFailure) as ctx:
                    grow_with_allocator(buf, limit, diff, 16, 1, allocate)
                self.assertIs(type(ctx.exception), GrowthFailure)
                self.assertEqual(seen, [])
            else:
                grow_with_allocator(buf, limit, diff, 16, 1, allocate)
                self.assertEqual(seen, [("alloc", (limit,))])
                self.assertEqual(buf.capacity, limit)

    def test_error_transfer_reads_only_the_low_words(self):
        seen = []

        def fail(old, ptr, cap, align, width):
            seen.append((old, ptr, cap, align, width))
            return (0x100000001, (1 << 64) + 4, -1)

        with self.assertRaises(AllocFailure) as ctx:
            grow(Buffer(), 0, 1, (1 << 64) + 8, 1, fail)
        self.assertEqual(seen, [(0, 0, 8, 8, 1)])
        self.assertEqual((ctx.exception.word1, ctx.exception.word2), (4, (1 << 64) - 1))
        with self.assertRaises(GrowthFailure) as zero:
            grow(Buffer(), 0, 1, 8, 1, lambda *args: (1, 1 << 64, 99))
        self.assertIs(type(zero.exception), GrowthFailure)


class TestNativeWidthExactness(unittest.TestCase):
    def test_bool_float_spellings_refuse(self):
        for make in (lambda: min_capacity(True),
                     lambda: new_capacity(True, 0, 1, 1),
                     lambda: new_capacity(0, 1.0, 1, 1),
                     lambda: new_capacity(0, 0, 1, True),
                     lambda: grow(Buffer(0, 0), 0, 1, True, 1,
                                  ok_allocator()),
                     lambda: grow(Buffer(0, True), 0, 1, 1, 1,
                                  ok_allocator())):
            with self.assertRaises(ValueError):
                make()

    def test_result_words_exact_and_descriptor_unchanged(self):
        buf = Buffer(4, 0x1000)
        with self.assertRaises(ValueError):
            grow(buf, 4, 1, 1, 1, lambda *a: (True, 0x5000, 0))
        self.assertEqual((buf.capacity, buf.data_ptr), (4, 0x1000))
        with self.assertRaises(ValueError):
            grow(buf, 4, 1, 1, 1, lambda *a: (0, 1.0, 0))
        self.assertEqual((buf.capacity, buf.data_ptr), (4, 0x1000))
        # word2 is unread on the success arm.
        self.assertEqual(
            grow(buf, 4, 1, 1, 1, lambda *a: (0, 0x5000, "unread")), 8)
        self.assertEqual(buf.data_ptr, 0x5000)

    def test_grow_validates_all_qwords_before_capacity(self):
        # A bool alignment plus a zero element size refuses as
        # non-exact, not as the capacity GrowthFailure, and the
        # descriptor is unchanged.
        buf = Buffer(4, 0x1000)
        with self.assertRaises(ValueError):
            grow(buf, 0, 1, True, 0, ok_allocator())
        self.assertEqual((buf.capacity, buf.data_ptr), (4, 0x1000))
        with self.assertRaises(ValueError):
            grow(Buffer(4, True), 0, 1, 8, 0, ok_allocator())

    def test_exact_descriptor_and_allocator(self):
        class SubBuffer(Buffer):
            pass

        class Duck:
            capacity = 4
            data_ptr = 0x1000

        calls = []

        def alloc(*args):
            calls.append(args)
            return (0, 0x5000, 0)

        for bad in (SubBuffer(4, 0x1000), Duck(), None):
            with self.assertRaises(ValueError):
                grow(bad, 4, 1, 1, 1, alloc)
        self.assertEqual(calls, [])
        buf = Buffer(4, 0x1000)
        for bad_alloc in (None, "x", 0):
            with self.assertRaises(ValueError):
                grow(buf, 4, 1, 1, 1, bad_alloc)
        self.assertEqual((buf.capacity, buf.data_ptr), (4, 0x1000))


class TestDeletedFields(unittest.TestCase):
    def test_deleted_descriptor_fields_refused(self):
        # Deleted capacity/data_ptr crashed raw AttributeError;
        # length is documented unread and stays unread.
        for field in ("capacity", "data_ptr"):
            buf = Buffer(4, 0x1000, length=3)
            delattr(buf, field)
            calls = []
            with self.assertRaises(ValueError):
                grow(buf, 4, 1, 1, 1,
                     lambda *a: calls.append(a) or (0, 0x5000, 0))
            self.assertEqual(calls, [])
        buf = Buffer(4, 0x1000, length=3)
        del buf.length
        self.assertEqual(grow(buf, 4, 1, 1, 1, ok_allocator()), 8)


class TestExactStoredFields(unittest.TestCase):
    def test_respelled_or_class_spelled_descriptor_fields_refused(self):
        class Resp(str):
            pass

        for field in ("capacity", "data_ptr"):
            buf = Buffer(4, 0x1000, length=3)
            buf.__dict__[Resp(field)] = buf.__dict__.pop(field)
            calls = []
            with self.assertRaises(ValueError):
                grow(buf, 4, 1, 1, 1,
                     lambda *a: calls.append(a) or (0, 0x5000, 0))
            self.assertEqual(calls, [])
        # A deleted slot spelled by a class attribute is not stored.
        buf = Buffer(4, 0x1000, length=3)
        del buf.capacity
        Buffer.capacity = 4
        try:
            with self.assertRaises(ValueError):
                grow(buf, 4, 1, 1, 1, ok_allocator())
        finally:
            del Buffer.capacity
        # length is documented unread: respelled, it stays unread.
        buf = Buffer(4, 0x1000, length=3)
        buf.__dict__[Resp("length")] = buf.__dict__.pop("length")
        self.assertEqual(grow(buf, 4, 1, 1, 1, ok_allocator()), 8)
        self.assertEqual((buf.capacity, buf.data_ptr), (8, 0x5000))



class TestSuccessNullDataPointer(unittest.TestCase):
    def test_success_null_data_pointer_refused(self):
        # The allocator callee publishes tag 0 only for a non-null
        # return (null takes tag 1), and the new capacity here is
        # at least 1, so a success word1 of 0 spells no allocation:
        # it must refuse with the descriptor unchanged, on the
        # fresh and the existing-buffer arms alike, for any
        # success tag and for a wide spelling that masks to 0.
        for buf, length, additional, elem_size, result in (
                (Buffer(0, 0, 0), 0, 1, 1, (0, 0, 0)),
                (Buffer(4, 0x1000, 4), 4, 1, 1, (0, 0, 0xDEAD)),
                (Buffer(2, 0x2000, 2), 2, 1, 24, (2, 0, 0)),
                (Buffer(0, 0, 0), 0, 1, 1, (0, 1 << 64, 0))):
            before = (buf.capacity, buf.data_ptr, buf.length)
            with self.assertRaises(ValueError):
                grow(buf, length, additional, 8, elem_size,
                     lambda *a: result)
            self.assertEqual(
                (buf.capacity, buf.data_ptr, buf.length), before)
        # A non-null success word still installs, and the tag-1
        # zero-word1 arm still reports capacity overflow.
        buf = Buffer(4, 0x1000, 4)
        self.assertEqual(grow(buf, 4, 1, 8, 1, ok_allocator(0x9000)), 8)
        self.assertEqual((buf.capacity, buf.data_ptr), (8, 0x9000))
        with self.assertRaises(GrowthFailure):
            grow(Buffer(4, 0x1000, 4), 4, 1, 8, 1,
                 lambda *a: (1, 0, 0xBBBB))



class PinnedConstants0145Tests(unittest.TestCase):
    def test_pinned_constants_refused_0145(self):
        # MASK64=255 refused length+additional=300 as a
        # 64-bit overflow and wrapped doubled capacity
        # 200 to 144 instead of 400.
        saved = tool0145.MASK64
        try:
            tool0145.MASK64 = 255
            for call in (lambda: new_capacity(0, 200, 100, 1),
                         lambda: new_capacity(200, 0, 0, 1),
                         lambda: min_capacity(1)):
                with self.assertRaisesRegex(
                        ValueError, 'not the pinned value'):
                    call()
        finally:
            tool0145.MASK64 = saved
        self.assertEqual(new_capacity(0, 200, 100, 1), 300)
        self.assertEqual(new_capacity(200, 0, 0, 1), 400)
        self.assertEqual(min_capacity(1), 8)

if __name__ == "__main__":
    unittest.main()
