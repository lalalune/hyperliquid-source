"""Regression: test_risk_i3916_oracle_clamp_exact_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_i3916_oracle_clamp_exact_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['Cargo.lock', 'Cargo.toml', 'README.md', 'batch.bin', 'heap.rs', 'main.rs', 'offline.log', 'records.json', 'register.py', 'replay.rs', 'support/Cargo.toml', 'support/lib.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
