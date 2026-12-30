"""Regression: test_dep_rmp_l1map_sequences_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dep_rmp_l1map_sequences_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1_a/Cargo.toml', 'harness/l1_a/src/lib.rs', 'harness/l1_c/Cargo.toml', 'harness/l1_c/src/lib.rs', 'harness/l1_d/Cargo.toml', 'harness/l1_d/src/lib.rs', 'harness/lib/Cargo.toml', 'harness/lib/src/l1_map.rs', 'harness/lib/src/lib.rs', 'harness/lib/src/ring_map.rs', 'harness/ring_a/Cargo.toml', 'harness/ring_a/src/lib.rs', 'harness/ring_c/Cargo.toml', 'harness/ring_c/src/lib.rs', 'harness/ring_d/Cargo.toml', 'harness/ring_d/src/lib.rs', 'offline.log', 'placed.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
