"""Regression: research/work-items/RE-001-dboptions-log-readahead-size-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-dboptions-log-readahead-size-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'builddboptions-60c2e20.objdump.txt', 'census.py', 'configoptions-ctor-60bb890.objdump.txt', 'dboptions-assign-60c3480.objdump.txt', 'dboptions-configurable-ctor-60a47f0.objdump.txt', 'dboptions-copy-ctor-5d38750.objdump.txt', 'dboptions-ctor-60b2db0.objdump.txt', 'dboptions-options-ctor-60b3280.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'immutabledboptions-copy-5da6bc0.objdump.txt', 'immutabledboptions-ctor-60a3b60.objdump.txt', 'parse-60cfb60.objdump.txt', 'persist-60d4a00.objdump.txt', 'persist-inner-60d2820.objdump.txt', 'records.json', 'relocations.txt', 'static-init-60aa2b0.objdump.txt', 'verify-options-60d13a0.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
