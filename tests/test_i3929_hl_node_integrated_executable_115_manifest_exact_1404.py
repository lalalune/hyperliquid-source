"""Regression: test_i3929_hl_node_integrated_executable_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i3929_hl_node_integrated_executable_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'acceptance.json', 'offline.log', 'record.py', 'run_tests.sh', 'runtime-acceptance.log', 'tests.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
