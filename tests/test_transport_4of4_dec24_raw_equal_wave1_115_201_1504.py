"""Regression: test_transport_4of4_dec24_raw_equal_wave1_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_4of4_dec24_raw_equal_wave1_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/async-greeting/Cargo.lock', 'harness/async-greeting/Cargo.toml', 'harness/evm-decode/Cargo.lock', 'harness/evm-decode/Cargo.toml', 'harness/ip-config-reader/Cargo.lock', 'harness/ip-config-reader/Cargo.toml', 'offline.log', 'placed.bin', 'placer.py', 'raw_equal.py', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
