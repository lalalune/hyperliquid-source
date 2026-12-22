"""Exact-index gates for the #115 Info API drop cross-check helper."""
import unittest

from info_api_drop_checks import _exact_index, check_failed_candidate, check_owner


class ExactIndex(unittest.TestCase):
    def test_rejects_bool_float_subclass_and_negative(self):
        class Sub(int):
            pass

        for bad in (True, False, 1.0, Sub(1), -1, "1", None):
            with self.assertRaises(ValueError):
                _exact_index(bad, "offset")

    def test_accepts_exact_non_negative(self):
        self.assertEqual(_exact_index(0, "offset"), 0)
        self.assertEqual(_exact_index(3, "record_index"), 3)

    def test_entry_points_gate_before_any_file_access(self):
        with self.assertRaises(ValueError):
            check_owner(None, None, {}, "owner", "packet", True, 0)
        with self.assertRaises(ValueError):
            check_owner(None, None, {}, "owner", "packet", 0, -1)
        with self.assertRaises(ValueError):
            check_failed_candidate(None, {}, "archive", True)


if __name__ == "__main__":
    unittest.main()
