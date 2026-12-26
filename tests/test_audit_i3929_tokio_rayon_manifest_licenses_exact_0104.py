"""Regression: tests/test_audit_i3929_tokio_rayon_crossbeam_wave2_census_115.py must pin the exact manifest entry set."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_audit_i3929_tokio_rayon_crossbeam_wave2_census_115.py')

class ManifestExactTests(unittest.TestCase):
    def test_exact_entry_set_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertNotIn("assertGreaterEqual(len(", src)
        self.assertIn("assertEqual({", src)
        # A dropped entry must not satisfy an exact-set check.
        self.assertNotEqual({"a.py"}, {"a.py", "verify.py"})

if __name__ == "__main__":
    unittest.main()
