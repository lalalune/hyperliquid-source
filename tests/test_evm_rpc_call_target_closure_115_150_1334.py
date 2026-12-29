"""Regression: test_evm_rpc_call_target_closure_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_evm_rpc_call_target_closure_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'calltargets.py', 'got.tsv', 'leads.py', 'offline.log', 'report.py', 'summary.json', 'targets.tsv', 'verify.py', 'vtable-gaps.tsv', 'vtable-targets.tsv', 'vtables.py']", src)
if __name__ == "__main__":
    unittest.main()
