"""Regression: test_abci_statede_bin_visit_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_abci_statede_bin_visit_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'select.py'}", src)

if __name__ == "__main__":
    unittest.main()
