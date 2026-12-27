"""Regression: test_consensus_bincode_decode_and_staking_byte_matches_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_consensus_bincode_decode_and_staking_byte_matches_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bincode_fork.rs', 'consensus_decode.rs', 'consensus_encode.rs', 'logic.rs', 'logic_stubs.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
