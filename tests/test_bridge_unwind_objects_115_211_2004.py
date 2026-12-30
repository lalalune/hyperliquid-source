"""Regression: test_bridge_unwind_objects_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_unwind_objects_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'control.py', 'keep.py', 'objects.json', 'offline.log', 'records.json', 'sweep_objects.py', 'ue.py', 'unwinding_callee.py']", src)
if __name__ == "__main__":
    unittest.main()
