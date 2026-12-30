"""Regression: test_node_runtime_connection_work_drop_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_connection_work_drop_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'compiler.json', 'connection.rs', 'offline.log', 'permit.rs', 'placed.bin', 'records.json', 'shift.json', 'tables.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
