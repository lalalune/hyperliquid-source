"""Regression: test_bridge_i3917_tag6_unlock_encoder_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_tag6_unlock_encoder_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness_min/Cargo.lock', 'harness_min/Cargo.toml', 'harness_min/src/main.rs', 'offline.log', 'records.json', 'unlock.o.bin', 'unlock.placed.bin', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
