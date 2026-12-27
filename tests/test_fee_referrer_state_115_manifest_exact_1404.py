"""Regression: test_fee_referrer_state_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_fee_referrer_state_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/a/Cargo.lock', 'harness/a/Cargo.toml', 'harness/a/src/lib.rs', 'harness/b/Cargo.lock', 'harness/b/Cargo.toml', 'harness/b/src/lib.rs', 'harness/c/Cargo.lock', 'harness/c/Cargo.toml', 'harness/c/src/lib.rs', 'negative.sh', 'offline.log', 'plan.json', 'select.py']", src)
if __name__ == "__main__":
    unittest.main()
