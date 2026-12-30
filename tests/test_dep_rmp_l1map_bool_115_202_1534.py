"""Regression: test_dep_rmp_l1map_bool_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_dep_rmp_l1map_bool_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/lib/Cargo.toml', 'harness/lib/src/l1_map.rs', 'harness/lib/src/lib.rs', 'harness/lib/src/ring_map.rs', 'harness/ring_f/Cargo.toml', 'harness/ring_f/src/lib.rs', 'offline.log', 'placed.bin', 'records.json']", src)
if __name__ == "__main__":
    unittest.main()
