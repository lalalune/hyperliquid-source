"""Regression: test_evm_call_targets_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_evm_call_targets_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'calltargets.py', 'got.tsv', 'leads.py', 'offline.log', 'README.md', 'report.py', 'summary.json', 'targets.tsv', 'verify.py', 'vtable-gaps.tsv', 'vtables.py', 'vtable-targets.tsv'}", src)

if __name__ == "__main__":
    unittest.main()
