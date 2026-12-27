"""Regression: test_action_dispatch_unwind_ledger_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_dispatch_unwind_ledger_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../tests/test_action_dispatch_unwind_ledger_115.py', 'README.md', 'action-drop.sh', 'collect.py', 'fixed-work.sh', 'ledger.py', 'ledger.tsv', 'objects.tsv', 'offline.log', 'packets.txt', 'padding.py', 'pdi-refresh.sh', 'summary.json']", src)

if __name__ == "__main__":
    unittest.main()
