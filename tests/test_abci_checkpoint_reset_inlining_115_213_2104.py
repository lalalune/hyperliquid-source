"""Regression: test_abci_checkpoint_reset_inlining_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_abci_checkpoint_reset_inlining_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'inline.log', 'probe.py', 'results.json', 'threshold-100.bin', 'threshold-101.bin']", src)
if __name__ == "__main__":
    unittest.main()
