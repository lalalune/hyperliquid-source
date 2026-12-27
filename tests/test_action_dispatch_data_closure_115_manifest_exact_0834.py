"""Regression: test_action_dispatch_data_closure_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_data_closure_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'data.py', 'jumptables.py', 'datacmp.py', 'projection.tsv', 'data-projection.tsv', 'data-refs.tsv', 'data-summary.json', 'jump-tables.tsv', 'data-compared.tsv', 'offline.log', '../../../tests/test_action_dispatch_data_closure_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
