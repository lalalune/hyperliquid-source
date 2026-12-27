"""Regression: test_assets_spot_pair_registration_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_assets_spot_pair_registration_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'cases.tsv', 'emulate.py', 'mutations.sh', 'offline.log', 'states.tsv', 'summary.json', 'verify.py'}", src)

if __name__ == "__main__":
    unittest.main()
