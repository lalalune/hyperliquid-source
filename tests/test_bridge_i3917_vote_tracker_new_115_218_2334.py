"""Regression: test_bridge_i3917_vote_tracker_new_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_bridge_i3917_vote_tracker_new_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'functions.py', 'objects.py', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/app/Cargo.toml', 'probe/app/src/main.rs', 'probe/support/Cargo.toml', 'probe/support/src/lib.rs', 'probe/votes/Cargo.toml', 'probe/votes/src/l1_map.rs', 'probe/votes/src/lib.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
