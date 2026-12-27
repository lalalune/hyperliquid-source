"""Regression: test_fee_day_parent_owned_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fee_day_parent_owned_rmp_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ftypes/Cargo.toml', 'harness/ftypes/src/lib.rs', 'harness/src/main.rs', 'harness/tracker/Cargo.toml', 'harness/tracker/src/lib.rs', 'offline.log', 'rebuilt.bin', 'rebuilt.hex', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
