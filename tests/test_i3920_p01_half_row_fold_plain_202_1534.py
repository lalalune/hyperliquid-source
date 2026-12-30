"""Regression: test_i3920_p01_half_row_fold_plain must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3920_p01_half_row_fold_plain.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'raw_equal.py', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/half_row_plain.rs']", src)
if __name__ == "__main__":
    unittest.main()
