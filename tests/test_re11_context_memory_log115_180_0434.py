"""Regression: test_re11_context_memory_log115.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_re11_context_memory_log115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'context-reads-cases.tsv', 'context-reads-constants.json', 'context-reads-instructions.tsv', 'context-reads-negative-controls.tsv', 'context-reads-outcome-classes.tsv', 'context-reads-summary.json', 'log-emit-cases.tsv', 'log-emit-constants.json', 'log-emit-instructions.tsv', 'log-emit-negative-controls.tsv', 'log-emit-outcome-classes.tsv', 'log-emit-summary.json', 'memory-range-cases.tsv', 'memory-range-constants.json', 'memory-range-decoded-instructions.tsv', 'memory-range-functions.tsv', 'memory-range-negative-controls.tsv', 'memory-range-outcome-classes.tsv', 'memory-range-summary.json', 'summary.json']", src)
if __name__ == "__main__":
    unittest.main()
