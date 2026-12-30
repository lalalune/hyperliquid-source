"""Regression: test_bridge_referenced_data_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_referenced_data_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.log', 'build.sh', 'data.bin', 'data.py', 'destinations.json', 'event_type.rs', 'facts.json', 'facts.py', 'offline.log', 'sources.py', 'users.json', 'windows.json']", src)
if __name__ == "__main__":
    unittest.main()
