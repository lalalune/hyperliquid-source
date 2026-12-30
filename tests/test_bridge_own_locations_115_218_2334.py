"""Regression: test_bridge_own_locations_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_own_locations_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'compiled.json', 'extract.py', 'locations.bin', 'locations.json', 'offline.log', 'placing.py', 'sources.py', 'texts.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
