"""Regression: test_vote_tracker_clone_subtree_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_vote_tracker_clone_subtree_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/agents.rs', 'harness/src/book.rs', 'harness/src/bridge.rs', 'harness/src/exch.rs', 'harness/src/exchange.rs', 'harness/src/locus.rs', 'harness/src/main.rs', 'harness/src/misc.rs', 'harness/src/oracle_hip3.rs', 'harness/src/records.rs', 'harness/src/small.rs', 'harness/src/spot_evm.rs', 'harness/src/trackers.rs', 'harness/src/votes.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
