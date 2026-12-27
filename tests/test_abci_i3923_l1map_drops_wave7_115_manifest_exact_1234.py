"""Regression: test_abci_i3923_l1map_drops_wave7_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_abci_i3923_l1map_drops_wave7_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'abci_drops_harness/Cargo.lock', 'abci_drops_harness/Cargo.toml', 'abci_drops_harness/src/main.rs', 'bodies.bin', 'records.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
