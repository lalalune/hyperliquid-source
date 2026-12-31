"""Regression: test_abci_i3923_dec24_vote_step_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_abci_i3923_dec24_vote_step_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/error.rs', 'probe/jem/Cargo.toml', 'probe/jem/lib.rs', 'probe/lib.rs', 'probe/map.rs', 'probe/outside.rs', 'probe/rounds.rs', 'probe/vote.rs', 'probe/votes.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
