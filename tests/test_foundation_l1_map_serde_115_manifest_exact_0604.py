"""Regression: test_foundation_l1_map_serde_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_foundation_l1_map_serde_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/mine.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/l2/Cargo.toml', 'harness/l2/src/lib.rs', 'harness/l3/Cargo.toml', 'harness/l3/src/lib.rs', 'harness/l4/Cargo.toml', 'harness/l4/src/lib.rs', 'harness/m/Cargo.toml', 'harness/m/src/lib.rs', 'harness/m/src/map.rs', 'harness/m/src/read.rs', 'harness/m2/Cargo.toml', 'harness/m2/src/lib.rs', 'harness/m2/src/map.rs', 'harness/m2/src/prealloc.rs', 'harness/m2/src/read.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json']", src)
if __name__ == "__main__":
    unittest.main()
