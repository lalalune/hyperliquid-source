"""Regression: test_risk_i3916_outcome_name_map_snapshot_469bca0_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_i3916_outcome_name_map_snapshot_469bca0_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'comparison.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
