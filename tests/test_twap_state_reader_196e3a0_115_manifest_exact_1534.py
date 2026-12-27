"""Regression: test_twap_state_reader_196e3a0_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_twap_state_reader_196e3a0_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.json', 'compare.py', 'control.log', 'fields.py', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
