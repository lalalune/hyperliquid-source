"""Regression: research/work-items/RE-001-blob-file-report-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-blob-file-report-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'export_excerpts.py', 'frames.txt', 'leaf_0x5dd3570.objdump', 'records.json', 'relocations.txt', 'reporter_0x5ef0670.objdump', 'tests/test_blob_file_report_115.py', 'tools/blob_file_report_115.py', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
