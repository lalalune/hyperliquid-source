"""Regression: test_vaults_distribute_match_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_vaults_distribute_match_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/amounts.rs', 'harness/base/src/err.rs', 'harness/base/src/l1_map/entry.rs', 'harness/base/src/l1_map/mod.rs', 'harness/base/src/lib.rs', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/dist/Cargo.toml', 'harness/dist/src/lib.rs', 'harness/eq/Cargo.toml', 'harness/eq/src/lib.rs', 'offline.log', 'packet.py', 'plan.json', 'rebuild.sh']", src)
if __name__ == "__main__":
    unittest.main()
