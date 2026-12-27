"""Regression: test_i3912_collect_nested_par_extend_fold must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3912_collect_nested_par_extend_fold.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'callers.py', 'check.log', 'check.py', 'offline.log', 'rayon/Cargo.lock', 'rayon/Cargo.toml', 'rayon/src/lib.rs', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
