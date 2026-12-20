"""Exact field-set guards for the string-field refresh model."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import string_field_refresh_54d10_115 as subject


def sso(data):
    return {"data": data, "heap": False, "capacity": None}


class ExactFieldSetTests(unittest.TestCase):
    def test_missing_field_refused_not_keyerror(self):
        for bad in ({"data": b"new", "heap": False},
                    {"heap": False, "capacity": None},
                    {"data": b"new", "capacity": None}):
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, "exactly"):
                    subject.refresh_string_field(sso(b"old"), bad)
                with self.assertRaisesRegex(ValueError, "exactly"):
                    subject.refresh_string_field(bad, sso(b"new"))

    def test_extra_field_refused(self):
        bad = dict(sso(b"new"), size=3)
        with self.assertRaisesRegex(ValueError, "exactly"):
            subject.refresh_string_field(sso(b"old"), bad)

    def test_exact_triple_still_refreshes(self):
        dest, frees = subject.refresh_string_field(sso(b"old"), sso(b"new"))
        self.assertEqual(dest, sso(b"new"))
        self.assertEqual(frees, [])


if __name__ == "__main__":
    unittest.main()
