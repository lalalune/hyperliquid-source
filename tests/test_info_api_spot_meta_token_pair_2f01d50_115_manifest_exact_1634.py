"""Regression: test_info_api_spot_meta_token_pair_2f01d50_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_info_api_spot_meta_token_pair_2f01d50_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ser_core/Cargo.toml', 'harness/ser_core/src/lib.rs', 'harness/ser_json/Cargo.toml', 'harness/ser_json/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
