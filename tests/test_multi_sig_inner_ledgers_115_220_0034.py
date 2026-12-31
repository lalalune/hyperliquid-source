"""Regression: test_multi_sig_inner_ledgers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_multi_sig_inner_ledgers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-010-i11358-multi-sig-inner-ledgers/README.md', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/arms.py', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/arms.tsv', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/check.py', 'research/work-items/RE-010-i11358-multi-sig-inner-ledgers/offline.log', 'tests/test_multi_sig_inner_ledgers_115.py']", src)
if __name__ == "__main__":
    unittest.main()
