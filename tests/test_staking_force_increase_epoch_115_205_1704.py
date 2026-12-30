"""Regression: test_staking_force_increase_epoch_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_force_increase_epoch_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/jem.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/sign.rs', 'harness/src/snapshots.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
