"""Regression: test_fees_right_names_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fees_right_names_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.py', 'keep-objects.sh', 'names.py', 'offline.log', 'plan.json', 'records.json']", src)
        self.assertIn("['README.md', 'comparison.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'windows.json', 'witnesses.json']", src)
if __name__ == "__main__":
    unittest.main()
