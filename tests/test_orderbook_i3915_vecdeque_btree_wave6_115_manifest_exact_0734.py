"""Regression: test_orderbook_i3915_vecdeque_btree_wave6_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_orderbook_i3915_vecdeque_btree_wave6_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'app/Cargo.toml', 'app/src/lib.rs', 'app/src/main.rs', 'comparison.json', 'dep/Cargo.toml', 'dep/src/lib.rs', 'placed.bin', 'unlinked.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
