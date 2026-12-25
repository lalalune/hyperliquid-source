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

    def test_box_self_raise_frees_box(self):
        # The ("self", CHILD) effect is the recursive drop call:
        # an emit raise there stands in for that call raising, so
        # the box arm's landing pad must still free the 32-byte
        # box before the exception propagates.
        seen = []
        emit = self.raising_emit(seen, ("self", CHILD))
        with self.assertRaises(RuntimeError):
            drop(Value(17, a=CHILD), heap_of({CHILD: Value(0)}), emit)
        self.assertEqual(
            seen, [("self", CHILD), ("dealloc", CHILD, 0x20)])

    def test_cleanup_raise_is_cleanup_panic(self):
        seen = []

        def emit(effect):
            seen.append(effect)
            if effect[0] == "twin":
                raise RuntimeError("drop raised")

        with self.assertRaises(CleanupPanic):
            drop(Value(20, a=4, b=BUF, c=3), EMPTY_HEAP, emit)
        self.assertEqual(seen, [("twin", BUF), ("twin", BUF + 0x20)])


class TestExactShapes(unittest.TestCase):
    def test_value_fields_are_exact_native_words(self):
        for args in ((True,), (1.0,), ("3",)):
            with self.assertRaises(ValueError):
                Value(*args)
        for kwargs in ({"a": True}, {"b": "ptr"}, {"c": 1.5}):
            with self.assertRaises(ValueError):
                Value(12, **kwargs)
        # Wide spellings read at native width, as the fields do.
        v = Value(0x100 + 12, a=(1 << 64) + 5, b=BUF + (1 << 64),
                  c=(1 << 64) + 9)
        self.assertEqual((v.tag, v.a, v.b, v.c), (12, 5, BUF, 9))
        self.assertEqual(drop(v, EMPTY_HEAP), [("dealloc", BUF, 5)])

    def test_drop_refuses_lying_shapes_before_effects(self):
        class LyingValue(Value):
            @property
            def tag(self):
                return 21

            def __init__(self):
                self.a = self.b = self.c = 0

        seen = []
        for value, heap, emit in (
                (LyingValue(), EMPTY_HEAP, seen.append),
                ({"tag": 0}, EMPTY_HEAP, seen.append),
                (Value(20, a=1, b=BUF, c=1), EMPTY_HEAP, "emit"),
                (Value(17, a=CHILD), None, seen.append),
                (Value(17, a=CHILD), heap_of({CHILD: {"tag": 0}}),
                 seen.append)):
            with self.assertRaises(ValueError):
                drop(value, heap, emit)
        self.assertEqual(seen, [])

    def test_emit_mutation_cannot_rewrite_the_drop(self):
        v = Value(20, a=4, b=BUF, c=2)

        def mutating_emit(effect):
            v.a = 0
            v.b = 0
            v.c = 99
            v.tag = 0

        self.assertEqual(
            drop(v, EMPTY_HEAP, mutating_emit),
            [("twin", BUF), ("twin", BUF + 0x20),
             ("dealloc", BUF, 4 << 5)])


    def test_deleted_modelled_fields_refuse_before_effects(self):
        for name in ("tag", "a", "b", "c"):
            v = Value(12, a=5, b=BUF, c=9)
            delattr(v, name)
            seen = []
            with self.assertRaises(ValueError):
                drop(v, EMPTY_HEAP, seen.append)
            self.assertEqual(seen, [])
        child = Value(0)
        del child.c
        seen = []
        with self.assertRaises(ValueError):
            drop(Value(17, a=CHILD), heap_of({CHILD: child}),
                 seen.append)
        self.assertEqual(seen, [("self", CHILD)])

    def test_element_addresses_wrap_at_qword_width(self):
        # Buffer near the top of the address space: element
        # pointer arithmetic wraps modulo 2**64 in both the
        # value-vector and pair-vector arms, cleanup included.
        top = (1 << 64) - 1
        self.assertEqual(
            drop(Value(20, a=0, b=top - 0x10, c=2), EMPTY_HEAP),
            [("twin", top - 0x10), ("twin", 0xF)])
        self.assertEqual(
            drop(Value(0x15, a=0, b=top - 0x10, c=2), EMPTY_HEAP),
            [("twin", top - 0x10), ("twin", 0xF),
             ("twin", 0x2F), ("twin", 0x4F)])
        seen = []

        def raising_emit(effect):
            seen.append(effect)
            raise RuntimeError("drop raised")

        with self.assertRaises(CleanupPanic):
            drop(Value(20, a=0, b=top - 0x10, c=2), EMPTY_HEAP,
                 raising_emit)
        self.assertEqual(seen, [("twin", top - 0x10), ("twin", 0xF)])


class TestBaseExceptionPads(unittest.TestCase):
    def test_pair_arm_base_exception_cleans_remainder(self):
        # Emit raising BaseException on the first twin: the pad
        # still drops the pair's second element, every later
        # pair, and the buffer dealloc, then re-raises by
        # identity instead of leaking the remainder.
        for error in (KeyboardInterrupt(), SystemExit(3)):
            seen = []
            def emit(effect, seen=seen, error=error):
                seen.append(effect)
                if len(seen) == 1:
                    raise error
            with self.assertRaises(type(error)) as ctx:
                drop(Value(0x15, a=1, b=BUF, c=2), EMPTY_HEAP, emit)
            self.assertIs(ctx.exception, error)
            self.assertEqual(seen, [("twin", BUF),
                                    ("twin", BUF + 0x20),
                                    ("twin", BUF + 0x40),
                                    ("twin", BUF + 0x60),
                                    ("dealloc", BUF, 0x40)])

    def test_box_arm_base_exception_frees_box(self):
        for error in (KeyboardInterrupt(), SystemExit(3)):
            seen = []
            def emit(effect, seen=seen, error=error):
                seen.append(effect)
                if effect == ("self", CHILD):
                    raise error
            child = Value(3)
            with self.assertRaises(type(error)) as ctx:
                drop(Value(17, a=CHILD), heap_of({CHILD: child}),
                     emit)
            self.assertIs(ctx.exception, error)
            self.assertEqual(seen, [("self", CHILD),
                                    ("dealloc", CHILD, 0x20)])

    def test_cleanup_base_exception_panics(self):
        # Second BaseException inside cleanup is terminal.
        seen = []
        def emit(effect):
            seen.append(effect)
            raise KeyboardInterrupt()
        with self.assertRaises(CleanupPanic):
            drop(Value(20, a=1, b=BUF, c=1), EMPTY_HEAP, emit)
        self.assertEqual(seen, [("twin", BUF), ("twin", BUF + 0x20)])


if __name__ == "__main__":
    unittest.main()
