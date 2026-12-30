"""Regression: test_risk_binary_inventory_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_binary_inventory_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'anchors.tsv', 'audit/audit.py', 'audit/by_source.tsv', 'audit/components.txt', 'audit/counts.json', 'audit/evidence.json.xz', 'audit/findings.tsv.xz', 'audit/lib.py', 'audit/node.py', 'audit/notable.tsv', 'audit/origin.py', 'audit/records.py', 'audit/reuse.py', 'audit/reuse.tsv', 'bodykeys.py', 'calls.tsv', 'checks.py', 'data.tsv', 'decisions.tsv', 'differences.tsv', 'features.py', 'fields.json', 'fields.py', 'fields.tsv', 'inventory.py', 'inventory.tsv', 'keys.tsv', 'measure.json', 'measure.py', 'moves.tsv', 'offline.log', 'open.tsv', 'receivers.tsv', 'relocations.json.xz', 'rules.py', 'scan.py', 'spec.py', 'summary.json', 'unwind.tsv', 'weak.tsv']", src)
if __name__ == "__main__":
    unittest.main()
