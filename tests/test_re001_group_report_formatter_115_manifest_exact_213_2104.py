"""Regression: research/work-items/RE-001-group-report-formatter-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-group-report-formatter-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'formatter_0x5f6c320.objdump', 'frames.txt', 'records.json', 'relocations.txt', 'replay.txt', 'signed-level.txt', 'tests/test_group_report_formatter_115.py', 'tools/group_report_formatter_115.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
