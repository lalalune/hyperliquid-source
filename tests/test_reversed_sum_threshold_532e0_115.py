import os
"""Tests for the node #115 flag-gated range reverse and sum threshold
model (tools/reversed_sum_threshold_532e0_115.py, routine 0x5d532e0,
RE-001)."""
import unittest

from tools.reversed_sum_threshold_532e0_115 import (
    Holder,
    check,
    consumer_branch,
    evaluate_range,
    reverse_in_place,
    sum_second_fields,
)


def el(first, second):
    return (first, second)


class TestReverse(unittest.TestCase):
    def test_empty_reverses_to_itself(self):
        self.assertEqual(reverse_in_place([]), [])

    def test_singleton_reverses_to_itself(self):
        self.assertEqual(reverse_in_place([el(1, 2)]), [el(1, 2)])

    def test_pair_swaps(self):
        self.assertEqual(reverse_in_place([el(1, 10), el(2, 20)]),
                         [el(2, 20), el(1, 10)])

    def test_odd_length_middle_stays(self):
        elems = [el(1, 10), el(2, 20), el(3, 30)]
        self.assertEqual(reverse_in_place(elems),
                         [el(3, 30), el(2, 20), el(1, 10)])

    def test_even_length_full_reverse(self):
        elems = [el(i, i * 10) for i in range(4)]
        self.assertEqual(reverse_in_place(elems), list(reversed(elems)))


class TestSum(unittest.TestCase):
    def test_first_fields_ignored(self):
        self.assertEqual(sum_second_fields([el(999, 5), el(1, 7)]), 12)

    def test_empty_sum_is_zero(self):
        self.assertEqual(sum_second_fields([]), 0)

    def test_wraps_mod_2_to_64(self):
        self.assertEqual(
            sum_second_fields([el(0, 1 << 63), el(0, 1 << 63)]), 0)

    def test_second_field_read_at_qword_width(self):
        # The second field is the qword at element +0x08: bits
        # above bit 63 never participate.
        self.assertEqual(sum_second_fields([el(0, (1 << 64) + 5)]), 5)
        self.assertEqual(sum_second_fields([el(0, -1)]), (1 << 64) - 1)
        self.assertTrue(evaluate_range([el(0, (1 << 64) + 0x8000)]))


class TestThreshold(unittest.TestCase):
    def test_at_threshold_is_false(self):
        self.assertFalse(evaluate_range([el(0, 0x7FFF)]))

    def test_just_above_threshold_small_count_is_true(self):
        # 0x8000 >> 8 == 0x80 == 128 >= 1.
        self.assertTrue(evaluate_range([el(0, 0x8000)]))

    def test_scaled_sum_below_count_is_false(self):
        # 0x8000 >> 8 == 128 < 129 elements.
        self.assertFalse(evaluate_range([el(0, 1)] * 129
                                        + [el(0, 0x8000 - 129)]))

    def test_scaled_sum_equal_count_is_true(self):
        # Sum 0x8000 over 128 elements: 128 >= 128.
        elems = [el(0, 0x40)] * 127 + [el(0, 0x8000 - 127 * 0x40)]
        self.assertEqual(len(elems), 128)
        self.assertTrue(evaluate_range(elems))

    def test_two_element_small_path(self):
        self.assertFalse(evaluate_range([el(0, 100), el(0, 200)]))
        self.assertTrue(evaluate_range([el(0, 0x8000), el(0, 0x8000)]))

    def test_many_elements_simd_shape(self):
        # 19 elements: SIMD pairs plus a one-element tail in the
        # binary; the model sums the same set either way.
        elems = [el(i, 0x1000) for i in range(19)]
        self.assertTrue(evaluate_range(elems))
        elems = [el(i, 10) for i in range(19)]
        self.assertFalse(evaluate_range(elems))


class TestCheck(unittest.TestCase):
    def test_flag_set_reverses_and_clears(self):
        holder = Holder([el(1, 0x8000), el(2, 0x8000)], flag=1)
        elems, flag_after, result = check(holder)
        self.assertEqual(elems, [el(2, 0x8000), el(1, 0x8000)])
        self.assertEqual(flag_after, 0)
        self.assertTrue(result)

    def test_flag_clear_leaves_order(self):
        holder = Holder([el(1, 0x8000), el(2, 0x8000)], flag=0)
        elems, flag_after, result = check(holder)
        self.assertEqual(elems, [el(1, 0x8000), el(2, 0x8000)])
        self.assertEqual(flag_after, 0)
        self.assertTrue(result)

    def test_flag_set_empty_still_clears_and_false(self):
        holder = Holder([], flag=1)
        elems, flag_after, result = check(holder)
        self.assertEqual(elems, [])
        self.assertEqual(flag_after, 0)
        self.assertFalse(result)

    def test_flag_set_singleton_clears(self):
        holder = Holder([el(9, 5)], flag=1)
        elems, flag_after, result = check(holder)
        self.assertEqual(elems, [el(9, 5)])
        self.assertEqual(flag_after, 0)
        self.assertFalse(result)

    def test_null_pair_uses_global_and_ignores_flag(self):
        holder = Holder(None, flag=1)
        elems, flag_after, result = check(
            holder, global_pair=[el(0, 0x8000)])
        self.assertIsNone(elems)
        self.assertEqual(flag_after, 1)
        self.assertTrue(result)

    def test_null_pair_empty_global_is_false(self):
        holder = Holder(None, flag=1)
        _elems, flag_after, result = check(holder, global_pair=[])
        self.assertEqual(flag_after, 1)
        self.assertFalse(result)

    def test_flag_read_as_one_byte(self):
        # 256 is the byte 0: no reversal. 257 is the byte 1.
        elems, flag_after, _ = check(
            Holder([el(1, 0x8000), el(2, 0x8000)], flag=256))
        self.assertEqual(elems, [el(1, 0x8000), el(2, 0x8000)])
        self.assertEqual(flag_after, 0)
        elems, flag_after, _ = check(
            Holder([el(1, 0x8000), el(2, 0x8000)], flag=257))
        self.assertEqual(elems, [el(2, 0x8000), el(1, 0x8000)])
        self.assertEqual(flag_after, 0)

    def test_null_pair_preserves_nonzero_flag_byte(self):
        _elems, flag_after, _ = check(
            Holder(None, flag=2), global_pair=[el(0, 0x8000)])
        self.assertEqual(flag_after, 2)

    def test_flag_and_second_fields_are_exact_integers(self):
        # The flag is one byte and each second field is one qword:
        # a bool must not alias the byte/qword 1, and a float must
        # be refused with ValueError, not crash with TypeError.
        for bad_flag in (True, False, 1.0, "1"):
            with self.assertRaises(ValueError):
                Holder([], flag=bad_flag)
        for bad_second in (True, 32768.0, "32768"):
            with self.assertRaises(ValueError):
                sum_second_fields([el(0, bad_second)])
            with self.assertRaises(ValueError):
                check(Holder([el(0, bad_second)], flag=0))
        # The first qword is never read, so it stays unvalidated.
        self.assertEqual(sum_second_fields([el("unread", 5)]), 5)
        # Genuine integers keep their native-width reading.
        self.assertEqual(Holder([], flag=257).flag, 1)
        self.assertEqual(sum_second_fields([el(0, (1 << 64) + 5)]), 5)

    def test_consumer_branch_refuses_non_integer_result(self):
        # check() returns a Python bool, so bool stays accepted;
        # a float/str result is refused instead of crashing.
        self.assertEqual(consumer_branch(True), "allocate")
        for bad_result in (1.0, "1", None):
            with self.assertRaises(ValueError):
                consumer_branch(bad_result)

    def test_consumer_branch(self):
        self.assertEqual(consumer_branch(True), "allocate")
        self.assertEqual(consumer_branch(False), "walk")
        # The consumer tests the returned byte: 256 is byte 0.
        self.assertEqual(consumer_branch(256), "walk")
        self.assertEqual(consumer_branch(257), "allocate")



class ReversedSumThreshold532e0115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'reversed_sum_threshold_532e0_115.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.Holder("ab", 0)
        with self.assertRaises(ValueError):
            tool.reverse_in_place("ab")
        with self.assertRaises(ValueError):
            tool.check({})
        with self.assertRaises(ValueError):
            tool.consumer_branch("x")
        self.assertEqual(tool.consumer_branch(True), "allocate")
        elements, flag, result = tool.check(tool.Holder([(0, 0x8000), (0, 0x8000)], flag=1))
        self.assertEqual((flag, result), (0, True))
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
