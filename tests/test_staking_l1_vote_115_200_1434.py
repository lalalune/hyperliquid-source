"""Regression: test_staking_l1_vote_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_staking_l1_vote_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/action.rs', 'harness/src/jem.rs', 'harness/src/l1_entry.rs', 'harness/src/l1_map.rs', 'harness/src/main.rs', 'harness/src/signatures.rs', 'harness/src/staking.rs', 'harness/src/tracker.rs', 'offline.log', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
