"""Regression: test_assets_token_info_pretty_second_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_token_info_pretty_second_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'check.py', 'objects.bin', 'offline.log', 'records.json', 'replies.rs']", src)
if __name__ == "__main__":
    unittest.main()
