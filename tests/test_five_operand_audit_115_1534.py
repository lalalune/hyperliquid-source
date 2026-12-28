"""Regression: test_five_operand_audit_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_five_operand_audit_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'audit.py', 'by_source.tsv', 'components.txt', 'counts.json', 'evidence.json.xz', 'findings.tsv.xz', 'lib.py', 'node.py', 'notable.tsv', 'offline.log', 'origin.py', 'records.py', 'reuse.py', 'reuse.tsv']", src)
if __name__ == "__main__":
    unittest.main()
