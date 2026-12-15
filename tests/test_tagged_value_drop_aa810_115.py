"""Tests for the node #115 tagged-value destructor model
(tools/tagged_value_drop_aa810_115.py, routine 0x57aa810, RE-001)."""
import unittest

from tools.tagged_value_drop_aa810_115 import CleanupPanic, Value, drop

BUF = 0x900000
CHILD = 0x800000


def heap_of(mapping):
    return lambda ptr: mapping[ptr]


EMPTY_HEAP = heap_of({})


class TestNoPayloadTags(unittest.TestCase):
    def test_all_no_payload_tags_have_no_effects(self):
        for tag in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 16, 18):
            v = Value(tag, a=7, b=BUF, c=3)
            self.assertEqual(drop(v, EMPTY_HEAP), [], f"tag {tag}")


class TestByteBufferTags(unittest.TestCase):
    def test_zero_capacity_is_a_no_op(self):
        for tag in (12, 14):
            self.assertEqual(drop(Value(tag, a=0, b=BUF, c=9), EMPTY_HEAP), [])

    def test_capacity_is_the_unshifted_dealloc_size(self):
        for tag in (12, 14):
            v = Value(tag, a=0x1234, b=BUF, c=9)
            self.assertEqual(drop(v, EMPTY_HEAP),
                             [("dealloc", BUF, 0x1234)], f"tag {tag}")

    def test_length_field_is_irrelevant(self):
        for c in (0, 1, 1 << 40):
            v = Value(12, a=5, b=BUF, c=c)
            self.assertEqual(drop(v, EMPTY_HEAP), [("dealloc", BUF, 5)])


class TestBoxTags(unittest.TestCase):
    def test_recursion_then_unconditional_box_free(self):
        child = Value(3)
        v = Value(17, a=CHILD)
        self.assertEqual(
            drop(v, heap_of({CHILD: child})),
            [("self", CHILD), ("dealloc", CHILD, 0x20)])

    def test_tag19_body_matches_tag17(self):
        child = Value(20, a=2, b=BUF, c=1)
        want = [("self", CHILD), ("twin", BUF), ("dealloc", BUF, 0x40),
                ("dealloc", CHILD, 0x20)]
        for tag in (17, 19):
            self.assertEqual(
                drop(Value(tag, a=CHILD), heap_of({CHILD: child})),
                want, f"tag {tag}")

    def test_nested_boxes_unwind_inside_out(self):
        inner = Value(0)
        mid = Value(19, a=CHILD + 0x40)
        v = Value(17, a=CHILD)
        heap = heap_of({CHILD: mid, CHILD + 0x40: inner})
        self.assertEqual(
            drop(v, heap),
            [("self", CHILD), ("self", CHILD + 0x40),
             ("dealloc", CHILD + 0x40, 0x20), ("dealloc", CHILD, 0x20)])


class TestVectorTag(unittest.TestCase):
    def test_elements_drop_forward_with_the_twin(self):
        v = Value(20, a=4, b=BUF, c=3)
        self.assertEqual(
            drop(v, EMPTY_HEAP),
            [("twin", BUF), ("twin", BUF + 0x20), ("twin", BUF + 0x40),
             ("dealloc", BUF, 4 << 5)])

    def test_zero_length_still_frees_the_buffer(self):
        v = Value(20, a=2, b=BUF, c=0)
        self.assertEqual(drop(v, EMPTY_HEAP), [("dealloc", BUF, 2 << 5)])

    def test_zero_capacity_skips_the_dealloc(self):
        v = Value(20, a=0, b=BUF, c=2)
        self.assertEqual(drop(v, EMPTY_HEAP),
                         [("twin", BUF), ("twin", BUF + 0x20)])


class TestPairVectorDefault(unittest.TestCase):
    def test_pairs_drop_both_halves_in_order(self):
        v = Value(21, a=2, b=BUF, c=2)
        self.assertEqual(
            drop(v, EMPTY_HEAP),
            [("twin", BUF), ("twin", BUF + 0x20),
             ("twin", BUF + 0x40), ("twin", BUF + 0x60),
             ("dealloc", BUF, 2 << 6)])

    def test_every_tag_above_20_takes_the_default_arm(self):
        for tag in (21, 22, 100, 255):
            v = Value(tag, a=1, b=BUF, c=1)
            self.assertEqual(
                drop(v, EMPTY_HEAP),
                [("twin", BUF), ("twin", BUF + 0x20),
                 ("dealloc", BUF, 1 << 6)], f"tag {tag}")

    def test_zero_pairs_and_zero_capacity(self):
        self.assertEqual(drop(Value(21, a=0, b=BUF, c=0), EMPTY_HEAP), [])
        self.assertEqual(drop(Value(21, a=3, b=BUF, c=0), EMPTY_HEAP),
                         [("dealloc", BUF, 3 << 6)])


class TestUnwindCleanup(unittest.TestCase):
    def raising_emit(self, seen, fail_at):
        def emit(effect):
            seen.append(effect)
            if effect == fail_at:
                raise RuntimeError("drop raised")
        return emit

    def test_vector_raise_drops_remainder_then_buffer(self):
        seen = []
        emit = self.raising_emit(seen, ("twin", BUF + 0x20))
        with self.assertRaises(RuntimeError):
            drop(Value(20, a=4, b=BUF, c=3), EMPTY_HEAP, emit)
        self.assertEqual(
            seen,
            [("twin", BUF), ("twin", BUF + 0x20),
             ("twin", BUF + 0x40), ("dealloc", BUF, 4 << 5)])

    def test_pair_first_half_raise_drops_second_and_later(self):
        seen = []
        emit = self.raising_emit(seen, ("twin", BUF))
        with self.assertRaises(RuntimeError):
            drop(Value(21, a=2, b=BUF, c=2), EMPTY_HEAP, emit)
        self.assertEqual(
            seen,
            [("twin", BUF), ("twin", BUF + 0x20),
             ("twin", BUF + 0x40), ("twin", BUF + 0x60),
             ("dealloc", BUF, 2 << 6)])

    def test_pair_second_half_raise_skips_current_pair(self):
        seen = []
        emit = self.raising_emit(seen, ("twin", BUF + 0x20))
        with self.assertRaises(RuntimeError):
            drop(Value(21, a=2, b=BUF, c=2), EMPTY_HEAP, emit)
        self.assertEqual(
            seen,
            [("twin", BUF), ("twin", BUF + 0x20),
             ("twin", BUF + 0x40), ("twin", BUF + 0x60),
             ("dealloc", BUF, 2 << 6)])

    def test_box_raise_frees_box_after_child_cleanup(self):
        seen = []
        emit = self.raising_emit(seen, ("twin", BUF))
        child = Value(20, a=2, b=BUF, c=2)
        with self.assertRaises(RuntimeError):
            drop(Value(17, a=CHILD), heap_of({CHILD: child}), emit)
        self.assertEqual(
            seen,
            [("self", CHILD), ("twin", BUF),
             ("twin", BUF + 0x20), ("dealloc", BUF, 2 << 5),
             ("dealloc", CHILD, 0x20)])

    def test_cleanup_raise_is_cleanup_panic(self):
        seen = []

        def emit(effect):
            seen.append(effect)
            if effect[0] == "twin":
                raise RuntimeError("drop raised")

        with self.assertRaises(CleanupPanic):
            drop(Value(20, a=4, b=BUF, c=3), EMPTY_HEAP, emit)
        self.assertEqual(seen, [("twin", BUF), ("twin", BUF + 0x20)])


class TestExactTagAndWords(unittest.TestCase):
    def test_tag_is_an_exact_byte(self):
        # The +0x00 tag byte selects the arm: bool/float/str and
        # int-subclass spellings refuse instead of aliasing a tag,
        # while a wide exact integer reads by its low byte.
        for bad in (True, 12.0, "12", None):
            with self.assertRaises(ValueError):
                Value(bad)
        class SubInt(int):
            pass
        with self.assertRaises(ValueError):
            Value(SubInt(12))
        self.assertEqual(
            drop(Value(256 + 12, a=5, b=BUF), EMPTY_HEAP),
            [("dealloc", BUF, 5)])
        self.assertEqual(
            drop(Value(-1, a=1, b=BUF, c=1), EMPTY_HEAP),
            [("twin", BUF), ("twin", BUF + 0x20),
             ("dealloc", BUF, 1 << 6)])
        # A tag mutated after construction is re-read exactly.
        v = Value(12, a=5, b=BUF)
        v.tag = True
        with self.assertRaises(ValueError):
            drop(v, EMPTY_HEAP)

    def test_words_are_exact_qwords_where_read(self):
        # A/B/C are qwords: bool/float/str spellings refuse on the
        # arm that reads them, before any effect is emitted.
        seen = []
        for v in (Value(12, a=True, b=BUF),
                  Value(12, a=5, b=BUF + 0.0),
                  Value(17, a="child"),
                  Value(20, a=1, b=BUF, c=1.0),
                  Value(21, a=1, b=None, c=1)):
            with self.assertRaises(ValueError):
                drop(v, EMPTY_HEAP, seen.append)
        self.assertEqual(seen, [])

    def test_words_read_at_qword_width(self):
        # Wide spellings wrap to the stored qword: a capacity of
        # 2**64 is zero, addresses and shifted sizes wrap mod 2**64.
        self.assertEqual(
            drop(Value(12, a=1 << 64, b=BUF), EMPTY_HEAP), [])
        self.assertEqual(
            drop(Value(20, a=(1 << 64) + 2, b=(1 << 64) + BUF,
                       c=(1 << 64) + 1), EMPTY_HEAP),
            [("twin", BUF), ("dealloc", BUF, 2 << 5)])
        self.assertEqual(
            drop(Value(20, a=1 << 61, b=BUF, c=0), EMPTY_HEAP),
            [("dealloc", BUF, 0)])
        self.assertEqual(
            drop(Value(21, a=1 << 62, b=BUF, c=0), EMPTY_HEAP),
            [("dealloc", BUF, 0)])
        top = (1 << 64) - 0x20
        self.assertEqual(
            drop(Value(20, a=0, b=top, c=2), EMPTY_HEAP),
            [("twin", top), ("twin", 0)])

    def test_unread_words_stay_unread(self):
        # No-payload arms read no word; the byte-buffer arms never
        # read C (and read B only when A is nonzero); the box arms
        # read neither B nor C; an empty vector/pair range with
        # zero capacity never reads B.
        self.assertEqual(
            drop(Value(0, a="x", b=None, c=1.0), EMPTY_HEAP), [])
        self.assertEqual(
            drop(Value(12, a=0, b="x", c="y"), EMPTY_HEAP), [])
        self.assertEqual(
            drop(Value(14, a=5, b=BUF, c="y"), EMPTY_HEAP),
            [("dealloc", BUF, 5)])
        self.assertEqual(
            drop(Value(17, a=CHILD, b="x", c=None),
                 heap_of({CHILD: Value(3)})),
            [("self", CHILD), ("dealloc", CHILD, 0x20)])
        self.assertEqual(
            drop(Value(20, a=0, b="x", c=0), EMPTY_HEAP), [])
        self.assertEqual(
            drop(Value(21, a=0, b="x", c=0), EMPTY_HEAP), [])

    def test_arm_words_snapshotted_before_effects(self):
        # An emit callback mutating the value cannot change the
        # remainder walk or the dealloc size of the arm in flight.
        v = Value(20, a=4, b=BUF, c=3)

        def mutate(effect):
            v.a = 99
            v.b = 0
            v.c = 0
            v.tag = 0
        self.assertEqual(
            drop(v, EMPTY_HEAP, mutate),
            [("twin", BUF), ("twin", BUF + 0x20),
             ("twin", BUF + 0x40), ("dealloc", BUF, 4 << 5)])

    def test_value_and_hooks_read_exactly(self):
        with self.assertRaises(ValueError):
            drop({"tag": 0}, EMPTY_HEAP)
        class SubValue(Value):
            pass
        with self.assertRaises(ValueError):
            drop(SubValue(0), EMPTY_HEAP)
        with self.assertRaises(ValueError):
            drop(Value(12, a=5, b=BUF), EMPTY_HEAP, emit="x")
        with self.assertRaises(ValueError):
            drop(Value(17, a=CHILD), heap={CHILD: Value(3)})


if __name__ == "__main__":
    unittest.main()
