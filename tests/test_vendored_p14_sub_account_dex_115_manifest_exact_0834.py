"""Regression: test_vendored_p14_sub_account_dex_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_vendored_p14_sub_account_dex_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'offline-first.log', 'offline.log', 'packet.py', 'plan.json', 'records.json'}", src)

if __name__ == "__main__":
    unittest.main()
