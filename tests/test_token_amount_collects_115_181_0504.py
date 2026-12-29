"""Regression: test_token_amount_collects_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_token_amount_collects_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/callee.rs', 'harness/jem.rs', 'harness/listed_amounts.rs', 'harness/main.rs', 'harness/side_amounts.rs', 'harness/spot.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
