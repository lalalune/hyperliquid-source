"""Regression: research/work-items/RE-001-optiontypeinfo-mismatches-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-optiontypeinfo-mismatches-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'builddboptions-60c2e20.objdump.txt', 'census-21b.tsv', 'census.py', 'census_21b.py', 'dboptions-ctor-60b2db0.objdump.txt', 'entries.tsv', 'export_excerpts.py', 'field-21b-owner-5a897e0.objdump.txt', 'frames.txt', 'gen_records.py', 'immutabledboptions-ctor-60a3b60.objdump.txt', 'pair-ctor-5d400f0.objdump.txt', 'record-dtor-5d3f950.objdump.txt', 'records.json', 'relocations.txt', 'static-initializer-60aa2b0.objdump.txt', 'string-ctor-609fb90.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
