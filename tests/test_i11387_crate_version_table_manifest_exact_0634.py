"""Regression: test_i11387_crate_version_table must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_i11387_crate_version_table.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'check_lock.py', 'lock-check-hl-node.log', 'offline.log', 'published.json', 'published.log', 'published.py', 'tab_probe.log', 'tab_probe.py', 'table.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
