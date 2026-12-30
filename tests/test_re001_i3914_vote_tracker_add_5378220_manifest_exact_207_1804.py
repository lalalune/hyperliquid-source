"""Regression: research/work-items/RE-001-i3914-vote-tracker-add-5378220/test_packet.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-vote-tracker-add-5378220/test_packet.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('self.assertEqual(sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'body.bin', 'check.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base-types/Cargo.toml', 'harness/base-types/src/lib.rs', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/action.rs', 'harness/src/main.rs', 'harness/src/vl1.rs', 'offline.log', 'records.json', 'test_packet.py']", src)
if __name__ == "__main__":
    unittest.main()
