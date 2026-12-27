"""Regression: test_funding_tracker_json_reader_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_funding_tracker_json_reader_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness-second/Cargo.lock', 'harness-second/Cargo.toml', 'harness-second/b/Cargo.toml', 'harness-second/b/src/main.rs', 'harness-second/l/Cargo.toml', 'harness-second/l/src/access.rs', 'harness-second/l/src/agents.rs', 'harness-second/l/src/book.rs', 'harness-second/l/src/bridge.rs', 'harness-second/l/src/exch.rs', 'harness-second/l/src/lib.rs', 'harness-second/l/src/oracle_hip3.rs', 'harness-second/l/src/records.rs', 'harness-second/l/src/seqel.rs', 'harness-second/l/src/small.rs', 'harness-second/l/src/spot_evm.rs', 'harness-second/l/src/trackers.rs', 'harness-second/l/src/vecseq.rs', 'harness-second/l/src/votes.rs', 'harness-second/u/Cargo.toml', 'harness-second/u/src/lib.rs', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/agents.rs', 'harness/l/src/book.rs', 'harness/l/src/bridge.rs', 'harness/l/src/exch.rs', 'harness/l/src/lib.rs', 'harness/l/src/oracle_hip3.rs', 'harness/l/src/records.rs', 'harness/l/src/small.rs', 'harness/l/src/spot_evm.rs', 'harness/l/src/trackers.rs', 'harness/l/src/votes.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'rebuild.py', 'records.json']", src)

if __name__ == "__main__":
    unittest.main()
