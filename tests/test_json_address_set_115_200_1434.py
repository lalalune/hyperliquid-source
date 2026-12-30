"""Regression: test_json_address_set_115.py must not false-pass on a duplicated manifest entry."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_json_address_set_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'address.rs', 'bodies.bin', 'context.py', 'linux.json', 'linux.log', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
