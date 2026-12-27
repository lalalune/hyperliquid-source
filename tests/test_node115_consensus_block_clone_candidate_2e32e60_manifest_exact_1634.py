"""Regression: test_node115_consensus_block_clone_candidate_2e32e60 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node115_consensus_block_clone_candidate_2e32e60.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'insn_diff.py', 'offline.log', 'rebuilt.bin', 'records.json', 'source/node.rs', 'source/rules.rs', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
