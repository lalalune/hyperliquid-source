"""Regression: test_risk_i3916_book_side_of_exact_3c087b0_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_risk_i3916_book_side_of_exact_3c087b0_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/Cargo.lock', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/Cargo.toml', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/README.md', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/comparison.json', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/main.rs', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/placed.bin', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/unlinked.bin', 'research/work-items/RE-007-i3916-risk-book-side-of-exact-3c087b0/verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
