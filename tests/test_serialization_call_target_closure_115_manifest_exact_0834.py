"""Regression: test_serialization_call_target_closure_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_serialization_call_target_closure_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'calltargets.py', 'got.tsv', 'offline.log', 'summary.json', 'targets.tsv', 'verify.py', 'vtable-targets.tsv', 'vtables.py'}", src)

if __name__ == "__main__":
    unittest.main()
