"""Regression: test_action_dispatch_i3924_u64_set_from_iter_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_i3924_u64_set_from_iter_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'offline.log', 'README.md', 'rebuilt.hex', 'records.json', 'sets.rs', 'sorts.rs', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
