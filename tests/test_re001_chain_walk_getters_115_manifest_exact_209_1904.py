"""Regression: research/work-items/RE-001-chain-walk-getters-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-chain-walk-getters-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'getter70_0x5eee5d0.objdump', 'getter78_0x5eee660.objdump', 'getter98_0x5eee6f0.objdump', 'head_0x5eee5b0.objdump', 'preserved/tests/test_chain_walk_getters_115.py', 'preserved/tools/chain_walk_getters_115.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
