"""Regression: test_deployer_token_filters_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_deployer_token_filters_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/callee.rs', 'harness/deployer_tokens.rs', 'harness/jem.rs', 'harness/main.rs', 'harness/token_set.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
