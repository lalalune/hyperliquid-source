"""Regression: test_foundation_i3906_btree_spec_from_iter_pair_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_i3906_btree_spec_from_iter_pair_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/driver/Cargo.toml', 'probe/driver/src/main.rs', 'probe/iter_probe/Cargo.toml', 'probe/iter_probe/src/lib.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
