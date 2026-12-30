"""Regression: test_foundation_profiled_read_arc_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_profiled_read_arc_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'candidate.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/dep/Cargo.toml', 'crate/dep/src/lib.rs', 'crate/src/main.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
