"""Regression: test_consensus_vote_tracker_rmp_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_consensus_vote_tracker_rmp_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base_l1map/Cargo.toml', 'harness/base_l1map/src/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'targets.json', 'verify.py']", src)

if __name__ == "__main__":
    unittest.main()
