"""Regression: research/work-items/RE-014-probe-gated-lookup-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-014-probe-gated-lookup-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'hash-61c34a0.objdump.txt', 'move-5f05310.objdump.txt', 'records.json', 'relocations.txt', 'thunk-5f0b050.objdump.txt', 'timer-5f05950.objdump.txt', 'verify.py', 'window-5f0d050.objdump.txt']", src)
if __name__ == "__main__":
    unittest.main()
