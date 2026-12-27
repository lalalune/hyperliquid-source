"""Regression: test_daily_fee_tiers_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_daily_fee_tiers_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['research/work-items/RE-012-i11358-daily-fee-tiers/README.md', 'research/work-items/RE-012-i11358-daily-fee-tiers/check.py', 'research/work-items/RE-012-i11358-daily-fee-tiers/offline.log', 'research/work-items/RE-012-i11358-daily-fee-tiers/vectors.tsv']", src)
if __name__ == "__main__":
    unittest.main()
