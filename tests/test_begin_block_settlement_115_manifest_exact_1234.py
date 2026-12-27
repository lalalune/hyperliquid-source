"""Regression: test_begin_block_settlement_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path

TARGET = Path(__file__).with_name('test_begin_block_settlement_115.py')

class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['../../../src/exchange/tests/begin_block_settlement_115.rs', '../../../src/exchange/tests/data/begin_block_settlement_115.tsv', '../../../src/exchange/tests/data/begin_block_settlement_dexes_115.tsv', '../../../tests/test_begin_block_settlement_115.py', 'README.md', 'dexes.log', 'probe.log', 'rust.log', 'settle.log', 'settle.py']", src)

if __name__ == "__main__":
    unittest.main()
