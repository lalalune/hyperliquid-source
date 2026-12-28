"""Regression: test_trigger_newtype_variant_json_21cea90_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_trigger_newtype_variant_json_21cea90_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/ext/Cargo.toml', 'harness/ext/src/lib.rs', 'harness/src/lib.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
