"""Regression: test_dex_registry_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dex_registry_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'anchors.tsv', 'bodykeys.py', 'callees.tsv', 'calls.tsv', 'checks.py', 'counted-twice.tsv', 'data.tsv', 'decisions.tsv', 'features.py', 'fields.tsv', 'gate.json', 'gate.py', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'leads.tsv', 'library.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'notable.tsv', 'offline.log', 'open.tsv', 'operands.tsv', 'reuse.tsv', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'types_keys.py', 'undecided.tsv', 'unrecorded.tsv', 'unwind-open.tsv', 'unwind.tsv', 'weak.tsv']", src)
if __name__ == "__main__":
    unittest.main()
