"""Regression: test_agy_abci_b1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_abci_b1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/base/Cargo.toml', 'crate/base/src/lib.rs', 'crate/src/lib.rs', 'crate/src/main.rs', 'crate/src/tracker.rs', 'crate/src/users.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
