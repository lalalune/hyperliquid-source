"""Regression: test_transport_4of4_dec24_raw_equal_wave4_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_raw_equal_wave4_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/abci-decode/Cargo.lock', 'harness/abci-decode/Cargo.toml', 'harness/consensus-decode/Cargo.lock', 'harness/consensus-decode/Cargo.toml', 'offline.log', 'placed.bin', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
