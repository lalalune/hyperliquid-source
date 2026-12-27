"""Regression: test_vaults_deposit_core_narrow_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_vaults_deposit_core_narrow_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'compare.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'locations.py', 'offline.log', 'rebuild.sh', 'steps.json', 'steps.sh']", src)

if __name__ == "__main__":
    unittest.main()
