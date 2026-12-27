"""Regression: test_node115_alloc_p03_vote_next_candidate must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_alloc_p03_vote_next_candidate.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'candidate.bin', 'compare.py', 'offline.log', 'probe/pr/Cargo.lock', 'probe/pr/Cargo.toml', 'probe/pr/rust-toolchain.toml', 'probe/pr/src/lib.rs', 'probe/vo/Cargo.toml', 'probe/vo/src/lib.rs', 'records.json', 'refresh.py', 'register.py']", src)
if __name__ == "__main__":
    unittest.main()
