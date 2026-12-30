"""Regression: test_action_wire_branch_port_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_action_wire_branch_port_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'data.bin', 'data.json', 'data.py', 'offline.log', 'place.py', 'placed.bin', 'records.json', 'register.py', 'specs.json']", src)
if __name__ == "__main__":
    unittest.main()
