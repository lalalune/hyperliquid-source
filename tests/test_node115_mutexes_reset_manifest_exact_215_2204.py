"""Regression: tools/node115_mutexes_reset.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'tools/node115_mutexes_reset.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_node115_mutexes_reset.py', '../../../tools/node115_mutexes_reset.py', 'EVIDENCE.md', 'README.md', 'dispatcher.hex', 'dispatcher.objdump.txt', 'node_mutexes.hex', 'node_mutexes.objdump.txt', 'node_reset.hex', 'node_reset.objdump.txt', 'node_root.hex', 'node_root.objdump.txt', 'node_stats.hex', 'node_stats.objdump.txt', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
