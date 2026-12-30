"""Regression: research/work-items/RE-001-level-stats-formatter-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-level-stats-formatter-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'getter_0x5eecbb0.objdump', 'group_sum_0x5f6c300.objdump', 'leaf_0x5da4de0.objdump', 'preserved/tests/test_level_stats_formatter_115.py', 'preserved/tools/level_stats_formatter_115.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
