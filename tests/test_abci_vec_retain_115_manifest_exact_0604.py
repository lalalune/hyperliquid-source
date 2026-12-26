"""Regression: test_abci_vec_retain_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_abci_vec_retain_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'bodies.bin', 'callers.py', 'negatives.py', 'offline.log', 'probe.rs', 'README.md', 'records.json', 'register.py', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
