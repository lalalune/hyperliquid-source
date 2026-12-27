"""Regression: test_node115_alloc_vote_row_set_clone_subtree must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_alloc_vote_row_set_clone_subtree.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]" if "self.assertEqual(sorted(line.split" in src else "assert sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/src/lib.rs', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
