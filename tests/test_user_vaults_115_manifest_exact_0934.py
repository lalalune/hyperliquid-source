"""Regression: test_user_vaults_115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_user_vaults_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-010-i11358-vaults/README.md', 'research/work-items/RE-010-i11358-vaults/check.py', 'research/work-items/RE-010-i11358-vaults/offline.log', 'research/work-items/RE-010-i11358-vaults/vectors.tsv']", src)

if __name__ == "__main__":
    unittest.main()
