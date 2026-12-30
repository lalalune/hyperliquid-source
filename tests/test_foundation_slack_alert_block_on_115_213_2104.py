"""Regression: test_foundation_slack_alert_block_on_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_slack_alert_block_on_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'forms.log', 'forms.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/build_mode.rs', 'harness/src/lib.rs', 'harness/src/lu.rs', 'harness/src/main.rs', 'harness/src/pads.rs', 'harness/src/slack_alert.rs', 'harness/up/Cargo.toml', 'harness/up/src/lib.rs', 'offline.log', 'packet.json', 'rebuild.py', 'records.json', 'static.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
