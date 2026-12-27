"""Regression: test_constants_freeze_abci_height_path_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_constants_freeze_abci_height_path_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'lib.rs', 'object.bin', 'offline.log', 'rebuild.py', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
