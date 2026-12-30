"""Regression: test_abci_root_leaf_lists_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_abci_root_leaf_lists_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'copies.json', 'copies.py', 'descriptors.bin', 'descriptors.json', 'descriptors.py', 'leaves.py', 'locus-successor.log', 'offline.log', 'probe.bin', 'records.json', 'target.json']", src)
if __name__ == "__main__":
    unittest.main()
