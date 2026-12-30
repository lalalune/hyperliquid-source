"""Regression: test_bridge_reader_types_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_reader_types_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'builds.json', 'comparison.json', 'compiled.json', 'extract.py', 'offline.log', 'placed.bin', 'placing.py', 'rebuild.py', 'rows.json', 'vendored.py']", src)
if __name__ == "__main__":
    unittest.main()
