"""Regression: test_action_dispatch_i3924_exchange_user_info_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_i3924_exchange_user_info_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'ext.rs', 'main.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
