"""Regression: test_operation_variant_operands_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_operation_variant_operands_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'capture.py', 'captured.json.xz', 'judge.py', 'keep.sh', 'names.py', 'offline.log', 'operands.py', 'operands.tsv.xz', 'windows.txt']", src)
if __name__ == "__main__":
    unittest.main()
