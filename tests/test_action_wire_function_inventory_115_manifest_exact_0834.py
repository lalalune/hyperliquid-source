"""Regression: test_action_wire_function_inventory_115 must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_action_wire_function_inventory_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'inventory.py', 'verify.py', 'checks.py', 'inventory.tsv', 'summary.json', 'offline.log', 'drop_glue_moves.py', 'drop-glue-moves.tsv', 'quorum_moves.py', 'quorum-moves.log', 'user_abstraction_moves.py', 'user-abstraction-moves.log', '../../../tests/test_action_wire_function_inventory_115.py'}", src)

if __name__ == "__main__":
    unittest.main()
