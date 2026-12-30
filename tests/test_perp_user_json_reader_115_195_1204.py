"""Regression: test_perp_user_json_reader_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_perp_user_json_reader_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'README.md', 'bodies.bin', 'context.py', 'linux.json', 'linux.log', 'offline.log', 'prepare.py', 'reader.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
