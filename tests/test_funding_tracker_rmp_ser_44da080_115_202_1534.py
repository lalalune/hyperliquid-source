"""Regression: test_funding_tracker_rmp_ser_44da080_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_funding_tracker_rmp_ser_44da080_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.hex', 'evidence.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/l1_map.rs', 'harness/l/src/lib.rs', 'harness/l/src/slot.rs', 'harness/l/src/trackers.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
