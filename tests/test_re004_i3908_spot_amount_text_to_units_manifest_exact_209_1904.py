"""Regression: research/work-items/RE-004-i3908-spot-amount-text-to-units/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3908-spot-amount-text-to-units/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'balances.tsv', 'emulate.py', 'offline.log', 'summary.json', 'vectors.tsv', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
