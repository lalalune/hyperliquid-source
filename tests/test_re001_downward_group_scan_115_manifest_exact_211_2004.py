"""Regression: research/work-items/RE-001-downward-group-scan-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-downward-group-scan-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'group_sum_0x5f6c300.objdump', 'index_leaf_0x5f6c740.objdump', 'leaf_0x5da4de0.objdump', 'records.json', 'relocations.txt', 'scanner_0x5d52bb0.objdump', 'stub_0x60d5390.objdump', 'tests/test_downward_group_scan_115.py', 'tools/downward_group_scan_115.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
