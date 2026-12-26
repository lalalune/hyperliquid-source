"""Regression: test_orderbook_twap_writers_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_orderbook_twap_writers_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/side.rs', 'harness/src/twap.rs', 'objects.py', 'offline.log', 'README.md', 'records.json', 'register.py', 'targets.json', 'verify.py', 'windows.json'}", src)

if __name__ == "__main__":
    unittest.main()
