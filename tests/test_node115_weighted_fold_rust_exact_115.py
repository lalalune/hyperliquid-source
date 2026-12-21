"""Exact u64 spellings for the two-span weighted fold model (#115)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import node115_weighted_fold_rust as subject

U64 = (1 << 64) - 1


class _IntSubclass(int):
    pass


class _TupleSubclass(tuple):
    pass


class _LyingMeta(type):
    def __eq__(cls, other):
        return other in (tuple, list)


class _ForgedSpan(tuple, metaclass=_LyingMeta):
    pass


class WeightedFoldExactTests(unittest.TestCase):
    def test_exact_inputs_unchanged(self):
        self.assertEqual(subject.model(1, 1, (0,), ()), "1")
        self.assertEqual(subject.model(1, 2, [1], [0]), "1")
        self.assertEqual(subject.model(0, 1, (0,), ()), "0")
        self.assertEqual(subject.model(2, 1, (0,), ()), "0")
        self.assertEqual(subject.model(U64, U64, (U64,), ()), "0")
        self.assertEqual(subject.model(1, U64, (U64, 1), ()), "0")

    def test_bool_float_and_subclass_words_refused(self):
        for args in [
            (True, 1, (0,), ()),
            (1.0, 1, (0,), ()),
            (_IntSubclass(1), 1, (0,), ()),
            (1, True, (1,), ()),
            (1, 1.0, (1,), ()),
            (1, _IntSubclass(2), (1,), ()),
            (1, 2, (True,), ()),
            (1, 2, (1.0,), ()),
            (1, 2, (), (_IntSubclass(1),)),
        ]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, "exact u64"):
                    subject.model(*args)

    def test_out_of_width_words_refused(self):
        for args in [
            (-1, 1, (0,), ()),
            (U64 + 1, 1, (0,), ()),
            (1, -1, (0,), ()),
            (1, U64 + 10, (U64,), ()),
            (1, 1, (-5,), ()),
            (1, 2, (U64 + 1,), ()),
        ]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, "exact u64"):
                    subject.model(*args)

    def test_non_exact_spans_refused(self):
        for args in [
            (1, 2, _TupleSubclass((1,)), ()),
            (1, 2, _ForgedSpan((1,)), ()),
            (1, 2, (), _ForgedSpan((1,))),
            (1, 2, {-5: 1}, ()),
            (1, 2, "1", ()),
            (1, 2, (value for value in (1,)), ()),
            (1, 2, (), None),
        ]:
            with self.subTest(args=args):
                with self.assertRaisesRegex(ValueError, "exact tuple or list"):
                    subject.model(*args)


if __name__ == "__main__":
    unittest.main()
