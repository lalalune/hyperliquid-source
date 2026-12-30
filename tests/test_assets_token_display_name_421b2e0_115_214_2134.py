"""Regression: test_assets_token_display_name_421b2e0_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_assets_token_display_name_421b2e0_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/spot.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
