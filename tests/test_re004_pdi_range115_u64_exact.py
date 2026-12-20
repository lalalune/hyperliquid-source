"""Exact-u64 guard tests for the node #115 PDI range model (RE-004)."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import re004_pdi_range115 as subject

MAX = subject.MAX


class PdiRangeU64ExactTests(unittest.TestCase):
    def test_valid_u64_boundaries_unchanged(self):
        self.assertEqual(subject.evaluate(0, 1, 0, 0), ("ok", "0"))
        self.assertEqual(subject.evaluate(0, 3, 2, 2), ("ok", "20002"))
        self.assertEqual(subject.evaluate(MAX, MAX, 0, 0),
                         ("out_of_range", ""))
        self.assertEqual(subject.evaluate(0, 1, MAX, 0), ("multiply", ""))
        self.assertEqual(subject.evaluate(MAX - 1, MAX, 0, 0),
                         ("ok", str(MAX - 1)))

    def test_non_exact_or_out_of_u64_inputs_refused(self):
        # bool is an int subclass, floats compare equal to ints, and
        # negative / wider-than-u64 values have no native qword form;
        # none may leak through as an "ok" result (e.g. value "-5").
        bad = [True, False, 0.0, 1.5, -1, MAX + 1, "0", None]
        for pos in range(4):
            for value in bad:
                args = [0, 2, 0, 0]
                args[pos] = value
                with self.assertRaisesRegex(ValueError, "exact u64"):
                    subject.evaluate(*args)


if __name__ == "__main__":
    unittest.main()
