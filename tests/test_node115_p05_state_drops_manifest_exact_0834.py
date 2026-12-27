"""Regression: test_node115_p05_state_drops must not false-pass on weakened evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_node115_p05_state_drops.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("{'README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/fam.rs', 'harness/l/src/lib.rs', 'harness/l/src/misc.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/serde_bytes/Cargo.toml', 'harness/serde_bytes/LICENSE-APACHE', 'harness/serde_bytes/LICENSE-MIT', 'harness/serde_bytes/src/bytearray.rs', 'harness/serde_bytes/src/bytebuf.rs', 'harness/serde_bytes/src/bytes.rs', 'harness/serde_bytes/src/de.rs', 'harness/serde_bytes/src/lib.rs', 'harness/serde_bytes/src/ser.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'replay.py'}", src)

if __name__ == "__main__":
    unittest.main()
