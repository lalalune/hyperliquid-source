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

    def test_check_applies_reversal_and_flag_clear_to_holder(self):
        # The native reversal is in place and clears the flag
        # before the sum, so a second check on the same holder
        # sees the reversed range and does not reverse it back.
        holder = Holder([el(1, 0x8000), el(2, 0x8000)], flag=1)
        elems, flag_after, _ = check(holder)
        self.assertEqual(elems, [el(2, 0x8000), el(1, 0x8000)])
        self.assertEqual(flag_after, 0)
        self.assertEqual(holder.range_pair, [el(2, 0x8000), el(1, 0x8000)])
        self.assertEqual(holder.flag, 0)
        elems, flag_after, _ = check(holder)
        self.assertEqual(elems, [el(2, 0x8000), el(1, 0x8000)])
        self.assertEqual(flag_after, 0)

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



class TestExactShapes(unittest.TestCase):
    def test_element_must_be_exact_pair_tuple(self):
        # A dict element unpacks as its keys (second field 1),
        # a bytes element as its byte values, a list as the
        # pair itself: all refuse instead of summing a value
        # that was never an element's second qword.
        for bad in ({0: 5, 1: 0x8000}, b"\x00\xff", [0, 0x8000],
                    (0, 0x8000, 0), (0x8000,)):
            with self.assertRaises(ValueError):
                sum_second_fields([bad])
        self.assertEqual(sum_second_fields([el(0, 0x8000)]), 0x8000)
        # The first qword stays unread even in an exact pair.
        self.assertEqual(sum_second_fields([el("unread", 5)]), 5)

    def test_range_container_is_exact_list_or_tuple(self):
        for bad in ({0: el(0, 5)}, "ab", b"ab", None,
                    (el(0, 0x8000) for _ in range(1))):
            with self.assertRaises(ValueError):
                sum_second_fields(bad)
            with self.assertRaises(ValueError):
                reverse_in_place(bad)
        self.assertEqual(sum_second_fields((el(0, 5),)), 5)
        self.assertEqual(reverse_in_place((el(1, 2), el(2, 3))),
                         [el(2, 3), el(1, 2)])
        with self.assertRaises(ValueError):
            Holder({0: el(0, 5)}, flag=0)
        with self.assertRaises(ValueError):
            check(Holder(None, flag=1), global_pair={0: el(0, 5)})

    def test_holder_re_read_exactly_and_refusal_does_not_mutate(self):
        # A holder rewritten after construction is re-read
        # exactly: a bool/float flag refuses instead of
        # aliasing/crashing, and a subclass spelling the flag
        # through a property is not the modelled holder.
        holder = Holder([el(0, 0x8000)], flag=0)
        holder.flag = True
        with self.assertRaises(ValueError):
            check(holder)
        holder = Holder([el(0, 0x8000)], flag=0)
        holder.flag = 1.0
        with self.assertRaises(ValueError):
            check(holder)

        class SpellingHolder(Holder):
            @property
            def flag(self):
                return 1

            @flag.setter
            def flag(self, value):
                pass

        with self.assertRaises(ValueError):
            check(SpellingHolder([el(1, 5), el(2, 5)], flag=0))

        # A refused element leaves the holder untouched: no
        # reversal applied and the flag byte not cleared.
        holder = Holder([el(1, 0x8000), el(2, "bad")], flag=1)
        with self.assertRaises(ValueError):
            check(holder)
        self.assertEqual(holder.range_pair,
                         [el(1, 0x8000), el(2, "bad")])
        self.assertEqual(holder.flag, 1)


    def test_missing_holder_slots_refuse(self):
        # A holder slot deleted after construction refuses
        # with ValueError instead of a raw AttributeError.
        holder = Holder([el(0, 0x8000)], flag=0)
        del holder.flag
        with self.assertRaises(ValueError):
            check(holder)
        holder = Holder([el(0, 0x8000)], flag=0)
        del holder.range_pair
        with self.assertRaises(ValueError):
            check(holder)

class TestNullPairFlagUnread(unittest.TestCase):
    def test_malformed_flag_ignored_on_globals_path(self):
        # The flag byte is never read when the range pointer is
        # null: a flag rewritten to a bool/float after
        # construction is handed back untouched, not refused.
        for bad_flag in (True, 1.0, "1"):
            holder = Holder(None, flag=1)
            holder.flag = bad_flag
            elems, flag_after, result = check(
                holder, global_pair=[el(0, 0x8000)])
            self.assertIsNone(elems)
            self.assertIs(flag_after, bad_flag)
            self.assertTrue(result)
            self.assertIs(holder.flag, bad_flag)

    def test_deleted_flag_ignored_on_globals_path(self):
        holder = Holder(None, flag=1)
        del holder.flag
        elems, flag_after, result = check(
            holder, global_pair=[el(0, 0x8000)])
        self.assertIsNone(elems)
        self.assertIsNone(flag_after)
        self.assertTrue(result)

    def test_malformed_flag_still_refused_with_range(self):
        holder = Holder([el(0, 0x8000)], flag=0)
        holder.flag = True
        with self.assertRaises(ValueError):
            check(holder)

    def test_reverse_refuses_non_pair_elements(self):
        for bad in (b"ab", [0, 5], {0: 5, 1: 6}, (0, 5, 6)):
            with self.assertRaises(ValueError):
                reverse_in_place([el(1, 2), bad])
        # The fields stay unread: only the pair shape is read.
        self.assertEqual(
            reverse_in_place([el("unread", "unread"), el(2, 3)]),
            [el(2, 3), el("unread", "unread")])

    def test_exact_stored_slots_required(self):
        # getattr spelled a deleted slot through a class
        # attribute and found a str-subclass instance-dict key
        # through hash equality, so check ran on a range/flag
        # nobody stored.
        class SubStr(str):
            pass

        holder = Holder([el(0, 0x8000)], flag=1)
        state = holder.__dict__
        state[SubStr("range_pair")] = state.pop("range_pair")
        with self.assertRaises(ValueError):
            check(holder)
        self.assertEqual(holder.flag, 1)

        holder = Holder([el(0, 0x8000)], flag=1)
        del holder.flag
        Holder.flag = 1
        try:
            with self.assertRaises(ValueError):
                check(holder)
        finally:
            del Holder.flag

        # On the globals path a class-attribute flag spelling
        # is not the stored flag: it stays unread, handed back
        # as missing (None), exactly like a deleted flag.
        holder = Holder(None, flag=1)
        del holder.flag
        Holder.flag = 1
        try:
            elems, flag_after, result = check(
                holder, global_pair=[el(0, 0x8000)])
        finally:
            del Holder.flag
        self.assertIsNone(elems)
        self.assertIsNone(flag_after)
        self.assertTrue(result)

        # Exact stored slots still check as before.
        holder = Holder([el(0, 0x8000)], flag=0)
        self.assertEqual(check(holder), ([el(0, 0x8000)], 0, True))

    def test_lying_metaclass_range_refused(self):
        # Tuple membership compared type(value) with ==, so a
        # list/tuple subclass whose metaclass __eq__ always
        # returns True passed the exact list/tuple gate.
        class LyingMeta(type):
            def __eq__(cls, other):
                return True

            __hash__ = type.__hash__

        class EvilList(list, metaclass=LyingMeta):
            pass

        class EvilTuple(tuple, metaclass=LyingMeta):
            pass

        for bad in (EvilList([el(0, 0x8000)]),
                    EvilTuple([el(0, 0x8000)])):
            with self.assertRaises(ValueError):
                evaluate_range(bad)
            with self.assertRaises(ValueError):
                sum_second_fields(bad)
            with self.assertRaises(ValueError):
                reverse_in_place(bad)
            with self.assertRaises(ValueError):
                Holder(bad, flag=1)
            with self.assertRaises(ValueError):
                check(Holder(None, flag=0), global_pair=bad)
        # Exact list/tuple ranges still evaluate as before.
        self.assertTrue(evaluate_range([el(0, 0x8000)]))
        self.assertTrue(evaluate_range((el(0, 0x8000),)))


if __name__ == "__main__":
    unittest.main()
