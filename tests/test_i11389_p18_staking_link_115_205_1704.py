"""Regression: test_i11389_p18_staking_link_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_i11389_p18_staking_link_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base_l1map/Cargo.toml', 'harness/base_l1map/src/lib.rs', 'harness/jem/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
