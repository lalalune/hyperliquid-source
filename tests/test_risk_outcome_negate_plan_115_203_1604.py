"""Regression: test_risk_outcome_negate_plan_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_risk_outcome_negate_plan_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'body.bin', 'build.sh', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/ext/Cargo.toml', 'harness/ext/src/err.rs', 'harness/ext/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/l1/src/outcome.rs', 'harness/l1/src/qtys/impl_wei.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/spot.rs', 'harness/l1/src/users.rs', 'offline.log', 'placed.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
