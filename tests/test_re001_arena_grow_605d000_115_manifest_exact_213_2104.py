"""Regression: research/work-items/RE-001-arena-grow-605d000-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-arena-grow-605d000-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['../../../tests/test_arena_grow_115.py', '../../../tools/arena_grow_115.py', 'README.md', 'census.py', 'differential.py', 'excerpts/cleanup-605cfd6.objdump.txt', 'excerpts/create-60d5000.objdump.txt', 'excerpts/frames.txt', 'excerpts/helpers-60d4f70.objdump.txt', 'excerpts/main-605d000.objdump.txt', 'excerpts/notify-605e830.objdump.txt', 'export_excerpts.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
